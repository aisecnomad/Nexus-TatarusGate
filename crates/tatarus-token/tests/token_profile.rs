//! The delegation token on the wire: the JSON encoding of its claims, ES256
//! signing, and the checks every reader runs, replayed against the Phase 0
//! token corpus (`conformance/vectors/token-profile.json`) and against tokens
//! built to break one check at a time.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::sync::OnceLock;

use proptest::prelude::*;
use serde_json::Value;
use tatarus_core::{
    BackendName, Jti, KeyId, PodUid, Reason, Refusal, ResourceUri, Sha256Digest, SpiffeId, Stage,
    Subject, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::jws::sign_compact;
use tatarus_crypto::{
    PublicKey, SignError, SignatureAlgorithm, Signer, SigningKey, b64_decode_strict,
    b64url_decode_strict, b64url_encode, sha256,
};
use tatarus_token::{
    ActorChain, ClaimsError, Confirmation, DelegationClaims, IssuerKeys, MAX_ACTOR_DEPTH,
    MAX_PINNED_KEYS, MAX_TOKEN_LEN, PinError, Scope, SigningError, TokenError, WorkingKey, verify,
};

const ISSUER: &str = "https://tokens.tatarusgate.example";
/// The `iat` of the specification's example token, in seconds.
const IAT: i64 = 1_795_478_400;
const NOW: UnixMillis = UnixMillis(IAT * 1000);

fn uri(s: &str) -> ResourceUri {
    ResourceUri::parse(s).unwrap()
}

fn spiffe(sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://prod.corp.example/ns/agents/sa/{sa}")).unwrap()
}

/// The Token Service's signing key for these tests, made once.
fn issuer_key() -> &'static SigningKey {
    static KEY: OnceLock<SigningKey> = OnceLock::new();
    KEY.get_or_init(|| SigningKey::generate(SignatureAlgorithm::Es256).unwrap())
}

/// Signs as the Token Service does, with a key that has no certificate. The
/// signer's own checks (an ES256 key named by its thumbprint) are made when
/// the working key is, so they surface here as the signing error.
fn sign(
    claims: &DelegationClaims,
    issuer: &ResourceUri,
    signer: &dyn Signer,
) -> Result<String, SigningError> {
    tatarus_token::sign(claims, issuer, &WorkingKey::uncertified(signer)?)
}

fn pinned(keys: &[&SigningKey]) -> IssuerKeys {
    IssuerKeys::uncertified(
        uri(ISSUER),
        keys.iter().map(|key| (key.key_id(), key.public_key())),
    )
    .unwrap()
}

/// The specification's example token: the third of the chain, to the ERP
/// billing tool, with its two actors.
fn example() -> DelegationClaims {
    DelegationClaims {
        operation: None,
        iss: uri(ISSUER),
        sub: Subject::User(UserHandle::parse("usr_7c1f3a9e5b2d4f08").unwrap()),
        client_id: BackendName::parse("reconciliation-agent").unwrap(),
        aud: uri("https://erp-billing.tools.corp.example/mcp"),
        iat: IAT,
        exp: IAT + 60,
        jti: Jti::parse("7f4b7d20-9a11-4e82-c019-b3f2a1c0d5e6").unwrap(),
        txn: Txn::parse("del-99481a0c-3e12-4b77-88c1-0029a8f71c44").unwrap(),
        scope: Scope::parse("ledger:read").unwrap(),
        hops_left: 1,
        pod_uid: PodUid::parse("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c33").unwrap(),
        cnf: Confirmation::SvidThumbprint(Sha256Digest::from_bytes([7; 32])),
        act: ActorChain::from_actors(vec![
            spiffe("reconciliation-agent"),
            spiffe("finops-coordinator"),
        ]),
        approval: None,
    }
}

fn payload_text(claims: &DelegationClaims) -> String {
    String::from_utf8(claims.to_json().unwrap()).unwrap()
}

/// The header the Token Service writes for `key`.
fn header_for(key: &SigningKey) -> String {
    format!(
        r#"{{"alg":"ES256","kid":"{}","typ":"at+jwt"}}"#,
        key.key_id().as_str()
    )
}

/// Signs exactly these header and payload bytes, however wrong they are.
fn forge(header: &str, payload: &str, key: &SigningKey) -> String {
    sign_compact(header.as_bytes(), payload.as_bytes(), key).unwrap()
}

fn refusal_of(token: &str) -> TokenError {
    verify(token, &pinned(&[issuer_key()]), NOW).unwrap_err()
}

/// A SPIFFE ID of exactly `len` bytes (at least 43), distinct for each `i`
/// below ten.
fn long_spiffe(i: usize, len: usize) -> SpiffeId {
    let head = format!("spiffe://prod.corp.example/ns/agents/sa/a{i}-");
    SpiffeId::parse(&format!("{head}{}", "x".repeat(len - head.len()))).unwrap()
}

/// A resource URI of exactly `len` bytes (at least 40).
fn long_uri(len: usize) -> ResourceUri {
    let head = "https://erp-billing.tools.corp.example/";
    uri(&format!("{head}{}", "p".repeat(len - head.len())))
}

/// The length of the token the issuer key signs for `claims`, counted here
/// from the encodings rather than taken from the crate.
fn token_len(claims: &DelegationClaims) -> usize {
    let header = b64url_encode(header_for(issuer_key()).as_bytes()).len();
    let payload = b64url_encode(&claims.to_json().unwrap()).len();
    let signature = b64url_encode(&[0u8; 64]).len();
    header + 1 + payload + 1 + signature
}

// ---------------------------------------------------------------------------
// The encoding
// ---------------------------------------------------------------------------

#[test]
fn the_example_token_is_encoded_in_one_spelling() {
    let text = payload_text(&example());
    let thumbprint = b64url_encode(&[7; 32]);
    assert_eq!(
        text,
        format!(
            concat!(
                r#"{{"iss":"https://tokens.tatarusgate.example","#,
                r#""aud":"https://erp-billing.tools.corp.example/mcp","#,
                r#""sub":"usr_7c1f3a9e5b2d4f08","client_id":"reconciliation-agent","#,
                r#""iat":1795478400,"exp":1795478460,"#,
                r#""jti":"7f4b7d20-9a11-4e82-c019-b3f2a1c0d5e6","#,
                r#""txn":"del-99481a0c-3e12-4b77-88c1-0029a8f71c44","#,
                r#""scope":"ledger:read","hops_left":1,"#,
                r#""pod_uid":"8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c33","#,
                r#""act":{{"sub":"spiffe://prod.corp.example/ns/agents/sa/reconciliation-agent","#,
                r#""act":{{"sub":"spiffe://prod.corp.example/ns/agents/sa/finops-coordinator"}}}},"#,
                r#""cnf":{{"x5t#S256":"{}"}}}}"#
            ),
            thumbprint
        )
    );
    assert_eq!(
        DelegationClaims::from_json(text.as_bytes()).unwrap(),
        example()
    );
}

#[test]
fn absent_claims_are_left_out_and_the_rest_round_trip() {
    let mut claims = example();
    claims.act = None;
    claims.cnf = Confirmation::DpopThumbprint(Sha256Digest::from_bytes([9; 32]));
    claims.approval = Some(Sha256Digest::from_bytes([0xab; 32]));
    let text = payload_text(&claims);
    assert!(!text.contains("\"act\""), "{text}");
    assert!(!text.contains("null"), "{text}");
    assert!(text.contains(&format!(r#""cnf":{{"jkt":"{}"}}"#, b64url_encode(&[9; 32]))));
    assert!(text.ends_with(&format!(r#""approval":"{}"}}"#, "ab".repeat(32))));
    assert_eq!(
        DelegationClaims::from_json(text.as_bytes()).unwrap(),
        claims
    );
}

/// Replaces `from` with `to` in a payload, exactly once.
fn replace_once(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from} in {text}");
    text.replacen(from, to, 1)
}

#[test]
fn the_decoder_refuses_every_other_shape() {
    let good = payload_text(&example());
    let thumbprint = b64url_encode(&[7; 32]);
    let cases: Vec<(&str, String, ClaimsError)> = vec![
        ("not JSON", "{".to_owned(), ClaimsError::Shape),
        ("trailing bytes", format!("{good}x"), ClaimsError::Shape),
        ("an array", format!("[{good}]"), ClaimsError::Shape),
        (
            "a tenant claim",
            replace_once(&good, r#""iss":"#, r#""tenant":"acme","iss":"#),
            ClaimsError::Shape,
        ),
        (
            "sub twice",
            replace_once(
                &good,
                r#""client_id":"#,
                r#""sub":"usr_0000000000000000","client_id":"#,
            ),
            ClaimsError::Shape,
        ),
        (
            // `\u0073ub` is `sub` to every JSON parser. A duplicate check on
            // the raw text would let the second spelling through.
            "sub twice, once escaped",
            replace_once(
                &good,
                r#""client_id":"#,
                r#""\u0073ub":"usr_0000000000000000","client_id":"#,
            ),
            ClaimsError::Shape,
        ),
        (
            "a null act",
            replace_once(
                &good,
                r#""act":{"sub":"spiffe://prod.corp.example/ns/agents/sa/reconciliation-agent","act":{"sub":"spiffe://prod.corp.example/ns/agents/sa/finops-coordinator"}},"#,
                r#""act":null,"#,
            ),
            ClaimsError::Shape,
        ),
        (
            "iat as a fraction",
            replace_once(&good, r#""iat":1795478400"#, r#""iat":1795478400.0"#),
            ClaimsError::Shape,
        ),
        (
            "aud as an array",
            replace_once(
                &good,
                r#""aud":"https://erp-billing.tools.corp.example/mcp""#,
                r#""aud":["https://erp-billing.tools.corp.example/mcp"]"#,
            ),
            ClaimsError::Shape,
        ),
        (
            "hops_left past a byte",
            replace_once(&good, r#""hops_left":1"#, r#""hops_left":256"#),
            ClaimsError::Shape,
        ),
        (
            "hops_left negative",
            replace_once(&good, r#""hops_left":1"#, r#""hops_left":-1"#),
            ClaimsError::Shape,
        ),
        (
            "an extra member in act",
            replace_once(
                &good,
                r#""act":{"sub":"spiffe://prod.corp.example/ns/agents/sa/reconciliation-agent""#,
                r#""act":{"client_id":"x","sub":"spiffe://prod.corp.example/ns/agents/sa/reconciliation-agent""#,
            ),
            ClaimsError::Shape,
        ),
        (
            "no sub",
            replace_once(&good, r#""sub":"usr_7c1f3a9e5b2d4f08","#, ""),
            ClaimsError::Missing("sub"),
        ),
        (
            "no iss",
            replace_once(&good, r#""iss":"https://tokens.tatarusgate.example","#, ""),
            ClaimsError::Missing("iss"),
        ),
        (
            "no iat",
            replace_once(&good, r#""iat":1795478400,"#, ""),
            ClaimsError::Missing("iat"),
        ),
        (
            "no exp",
            replace_once(&good, r#""exp":1795478460,"#, ""),
            ClaimsError::Missing("exp"),
        ),
        (
            "no jti",
            replace_once(
                &good,
                r#""jti":"7f4b7d20-9a11-4e82-c019-b3f2a1c0d5e6","#,
                "",
            ),
            ClaimsError::Missing("jti"),
        ),
        (
            "no cnf",
            replace_once(
                &good,
                &format!(r#","cnf":{{"x5t#S256":"{thumbprint}"}}"#),
                "",
            ),
            ClaimsError::Missing("cnf"),
        ),
        (
            "an e-mail address as sub",
            replace_once(&good, "usr_7c1f3a9e5b2d4f08", "alice@corp.example"),
            ClaimsError::Malformed("sub"),
        ),
        (
            "iat zero",
            replace_once(&good, r#""iat":1795478400"#, r#""iat":0"#),
            ClaimsError::Malformed("iat"),
        ),
        (
            "a jti that is not a UUID",
            replace_once(
                &good,
                "7f4b7d20-9a11-4e82-c019-b3f2a1c0d5e6",
                "profile-example",
            ),
            ClaimsError::Malformed("jti"),
        ),
        (
            "a txn without its prefix",
            replace_once(
                &good,
                "del-99481a0c-3e12-4b77-88c1-0029a8f71c44",
                "99481a0c-3e12-4b77-88c1-0029a8f71c44",
            ),
            ClaimsError::Malformed("txn"),
        ),
        (
            "an empty scope",
            replace_once(&good, r#""scope":"ledger:read""#, r#""scope":"""#),
            ClaimsError::Malformed("scope"),
        ),
        (
            "a scope with two spaces",
            replace_once(
                &good,
                r#""scope":"ledger:read""#,
                r#""scope":"ledger:read  ledger:write""#,
            ),
            ClaimsError::Malformed("scope"),
        ),
        (
            "an actor that is not a SPIFFE ID",
            replace_once(
                &good,
                "spiffe://prod.corp.example/ns/agents/sa/finops-coordinator",
                "finops-coordinator",
            ),
            ClaimsError::Malformed("act"),
        ),
        (
            "an act level with no sub",
            replace_once(
                &good,
                r#"{"sub":"spiffe://prod.corp.example/ns/agents/sa/finops-coordinator"}"#,
                "{}",
            ),
            ClaimsError::Malformed("act"),
        ),
        (
            "two confirmation methods",
            replace_once(
                &good,
                &format!(r#""cnf":{{"x5t#S256":"{thumbprint}"}}"#),
                &format!(r#""cnf":{{"x5t#S256":"{thumbprint}","jkt":"{thumbprint}"}}"#),
            ),
            ClaimsError::Malformed("cnf"),
        ),
        (
            "no confirmation method",
            replace_once(&good, &format!(r#"{{"x5t#S256":"{thumbprint}"}}"#), "{}"),
            ClaimsError::Malformed("cnf"),
        ),
        (
            "a padded thumbprint",
            replace_once(&good, &thumbprint, &format!("{thumbprint}=")),
            ClaimsError::Malformed("cnf"),
        ),
        (
            "a thumbprint of 31 bytes",
            replace_once(&good, &thumbprint, &b64url_encode(&[7; 31])),
            ClaimsError::Malformed("cnf"),
        ),
        (
            "an approval digest with a prefix",
            replace_once(
                &good,
                r#""hops_left":1,"#,
                &format!(r#""approval":"sha256:{}","hops_left":1,"#, "ab".repeat(32)),
            ),
            ClaimsError::Malformed("approval"),
        ),
    ];
    for (name, payload, expected) in cases {
        assert_eq!(
            DelegationClaims::from_json(payload.as_bytes()),
            Err(expected),
            "{name}: {payload}"
        );
    }
}

#[test]
fn an_actor_chain_deeper_than_the_platform_allows_is_refused() {
    fn nested(depth: usize) -> String {
        let mut act = String::new();
        for level in (0..depth).rev() {
            let inner = if act.is_empty() {
                String::new()
            } else {
                format!(r#","act":{act}"#)
            };
            act = format!(
                r#"{{"sub":"spiffe://prod.corp.example/ns/agents/sa/agent-{level}"{inner}}}"#
            );
        }
        act
    }
    let mut claims = example();
    claims.act = None;
    let base = payload_text(&claims);
    let with = |depth: usize| {
        replace_once(
            &base,
            r#","cnf":"#,
            &format!(r#","act":{},"cnf":"#, nested(depth)),
        )
    };
    let deepest = DelegationClaims::from_json(with(MAX_ACTOR_DEPTH).as_bytes()).unwrap();
    assert_eq!(deepest.act.unwrap().depth(), MAX_ACTOR_DEPTH);
    assert_eq!(
        DelegationClaims::from_json(with(MAX_ACTOR_DEPTH + 1).as_bytes()),
        Err(ClaimsError::Malformed("act"))
    );
}

// ---------------------------------------------------------------------------
// Signing and verification
// ---------------------------------------------------------------------------

#[test]
fn a_signed_token_verifies_to_the_same_claims() {
    let key = issuer_key();
    let token = sign(&example(), &uri(ISSUER), key).unwrap();
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(
        b64url_decode_strict(parts[0]).unwrap(),
        header_for(key).into_bytes()
    );
    assert_eq!(
        b64url_decode_strict(parts[1]).unwrap(),
        example().to_json().unwrap()
    );
    let verified = verify(&token, &pinned(&[key]), NOW).unwrap();
    assert_eq!(verified.claims(), &example());
    assert_eq!(verified.key_id(), &key.key_id());
    assert_eq!(verified.into_claims(), example());
}

#[test]
fn rotation_keeps_the_old_key_until_it_is_unpinned() {
    let old = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let new = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let token = sign(&example(), &uri(ISSUER), &old).unwrap();
    let both = pinned(&[&old, &new]);
    assert_eq!(verify(&token, &both, NOW).unwrap().key_id(), &old.key_id());
    assert_eq!(
        verify(&token, &pinned(&[&new]), NOW),
        Err(TokenError::UnknownKey)
    );
}

#[test]
fn a_token_is_current_from_one_second_before_its_iat_until_its_exp() {
    let keys = pinned(&[issuer_key()]);
    let token = sign(&example(), &uri(ISSUER), issuer_key()).unwrap();
    let exp_ms = (IAT + 60) * 1000;
    assert!(verify(&token, &keys, UnixMillis(IAT * 1000 - 1000)).is_ok());
    assert_eq!(
        verify(&token, &keys, UnixMillis(IAT * 1000 - 1001)),
        Err(TokenError::NotYetValid)
    );
    assert!(verify(&token, &keys, UnixMillis(exp_ms - 1)).is_ok());
    assert_eq!(
        verify(&token, &keys, UnixMillis(exp_ms)),
        Err(TokenError::Expired)
    );
}

#[test]
fn the_algorithm_comes_from_the_pin_and_never_from_the_header() {
    let key = issuer_key();
    let payload = payload_text(&example());
    let kid = key.key_id();
    let header = |alg: &str| {
        format!(
            r#"{{"alg":"{alg}","kid":"{}","typ":"at+jwt"}}"#,
            kid.as_str()
        )
    };

    // An unsigned token has an empty third segment, which is not a token.
    let unsigned = format!(
        "{}.{}.",
        b64url_encode(header("none").as_bytes()),
        b64url_encode(payload.as_bytes())
    );
    assert_eq!(refusal_of(&unsigned), TokenError::Malformed);

    // HS256 keyed with the public key, the classic confusion: a 32-byte tag
    // is not an ES256 signature, whatever the header says.
    let input = format!(
        "{}.{}",
        b64url_encode(header("HS256").as_bytes()),
        b64url_encode(payload.as_bytes())
    );
    let mut keyed = key.public_key().to_spki_der();
    keyed.extend_from_slice(input.as_bytes());
    let tag = sha256(&keyed);
    let confused = format!("{input}.{}", b64url_encode(tag.as_bytes()));
    assert_eq!(refusal_of(&confused), TokenError::Signature);

    // A real ES256 signature under a header that names another algorithm.
    for alg in ["none", "HS256", "RS256", "ES384", "EdDSA", "es256"] {
        assert_eq!(
            refusal_of(&forge(&header(alg), &payload, key)),
            TokenError::Header,
            "{alg}"
        );
    }
}

#[test]
fn the_header_is_exactly_alg_kid_and_typ() {
    let key = issuer_key();
    let kid = key.key_id();
    let kid = kid.as_str();
    let payload = payload_text(&example());
    let headers = [
        format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"JWT"}}"#),
        format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"id_token+jwt"}}"#),
        format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"application/at+jwt"}}"#),
        format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"AT+JWT"}}"#),
        format!(r#"{{"alg":"ES256","kid":"{kid}"}}"#),
        r#"{"alg":"ES256","typ":"at+jwt"}"#.to_owned(),
        format!(r#"{{"kid":"{kid}","typ":"at+jwt"}}"#),
        format!(
            r#"{{"alg":"ES256","kid":"{kid}","typ":"at+jwt","jku":"https://keys.attacker.example/"}}"#
        ),
        format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"at+jwt","crit":["exp"]}}"#),
        format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"at+jwt","typ":"at+jwt"}}"#),
        format!(r#"{{"alg":"ES256","kid":"{kid}","kid":"{kid}","typ":"at+jwt"}}"#),
        format!(r#"{{"alg":"ES256","kid":"{kid}","typ":null}}"#),
        format!(r#"{{"alg":"ES256","kid":"{kid}/../x","typ":"at+jwt"}}"#),
        r#"{"alg":"ES256","kid":"","typ":"at+jwt"}"#.to_owned(),
        "[]".to_owned(),
    ];
    for header in headers {
        assert_eq!(
            refusal_of(&forge(&header, &payload, key)),
            TokenError::Header,
            "{header}"
        );
    }
}

#[test]
fn the_kid_chooses_a_pinned_key_and_the_signature_must_be_that_keys() {
    let pinned_key = issuer_key();
    let other = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let payload = payload_text(&example());
    // Signed by a key that is not pinned, under a kid that is.
    let impostor = forge(&header_for(pinned_key), &payload, &other);
    assert_eq!(refusal_of(&impostor), TokenError::Signature);
    // Signed by a pinned key, under the kid of another pinned key.
    let both = pinned(&[pinned_key, &other]);
    let crossed = forge(&header_for(&other), &payload, pinned_key);
    assert_eq!(verify(&crossed, &both, NOW), Err(TokenError::Signature));
    // A kid nobody pinned.
    let unknown = forge(
        r#"{"alg":"ES256","kid":"unknown-issuer-key","typ":"at+jwt"}"#,
        &payload,
        pinned_key,
    );
    assert_eq!(refusal_of(&unknown), TokenError::UnknownKey);
}

#[test]
fn claims_outside_the_platforms_bounds_are_refused_even_when_signed() {
    let key = issuer_key();
    let signed = |claims: &DelegationClaims| forge(&header_for(key), &payload_text(claims), key);
    let mut other_issuer = example();
    other_issuer.iss = uri("https://tokens.elsewhere.example");
    assert_eq!(refusal_of(&signed(&other_issuer)), TokenError::WrongIssuer);
    let mut cases = Vec::new();
    let mut long = example();
    long.exp = IAT + 61;
    cases.push(long);
    let mut instant = example();
    instant.exp = IAT;
    cases.push(instant);
    let mut backwards = example();
    backwards.exp = IAT - 1;
    cases.push(backwards);
    let mut hops = example();
    hops.hops_left = 4;
    cases.push(hops);
    for claims in &cases {
        assert_eq!(
            refusal_of(&signed(claims)),
            TokenError::OutOfBounds,
            "{claims:?}"
        );
    }
    let mut early = example();
    early.iat = IAT + 2;
    early.exp = IAT + 60;
    assert_eq!(refusal_of(&signed(&early)), TokenError::NotYetValid);
    let mut tenant = payload_text(&example());
    tenant = replace_once(&tenant, r#""iss":"#, r#""tenant":"acme","iss":"#);
    assert_eq!(
        refusal_of(&forge(&header_for(key), &tenant, key)),
        TokenError::Claims(ClaimsError::Shape)
    );
}

#[test]
fn an_oversized_or_misencoded_token_is_refused_before_any_key_is_used() {
    let token = sign(&example(), &uri(ISSUER), issuer_key()).unwrap();
    let padded = format!("{token}{}", "A".repeat(MAX_TOKEN_LEN));
    assert_eq!(refusal_of(&padded), TokenError::Malformed);
    for broken in [
        format!("{token}\n"),
        format!(" {token}"),
        format!("{token}.x"),
        token.replacen('.', "..", 1),
        format!("{token}="),
    ] {
        assert_eq!(refusal_of(&broken), TokenError::Malformed, "{broken:?}");
    }
}

#[test]
fn the_service_signs_only_what_every_reader_accepts() {
    let key = issuer_key();
    let ed25519 = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    assert_eq!(
        sign(&example(), &uri(ISSUER), &ed25519),
        Err(SigningError::WrongAlgorithm)
    );
    assert_eq!(
        sign(&example(), &uri("https://tokens.elsewhere.example"), key),
        Err(SigningError::OutOfBounds)
    );
    for change in [
        (|c: &mut DelegationClaims| c.exp = c.iat + 61) as fn(&mut DelegationClaims),
        |c| c.exp = c.iat,
        |c| c.hops_left = 4,
        |c| {
            c.iat = 0;
            c.exp = 60;
        },
    ] {
        let mut claims = example();
        change(&mut claims);
        assert_eq!(
            sign(&claims, &uri(ISSUER), key),
            Err(SigningError::OutOfBounds)
        );
    }
    assert!(SigningError::Signer.is_dependency_failure());
    for error in [
        SigningError::WrongAlgorithm,
        SigningError::OutOfBounds,
        SigningError::KeyId,
        SigningError::Certificate,
        SigningError::Encoding,
    ] {
        assert!(!error.is_dependency_failure(), "{error:?}");
    }
}

/// Finding 1 of the read in ledger comment 7420242981: `sign` wrote tokens
/// longer than `verify` reads. Eight actors with identities of 588 bytes, the
/// longest Kubernetes-shaped SPIFFE ID, and a 2,000-byte audience make a
/// token of almost ten kilobytes.
#[test]
fn a_token_longer_than_any_reader_accepts_is_never_signed() {
    let key = issuer_key();
    let mut claims = example();
    claims.act =
        ActorChain::from_actors((0..MAX_ACTOR_DEPTH).map(|i| long_spiffe(i, 588)).collect());
    claims.aud = long_uri(2000);
    assert!(token_len(&claims) > MAX_TOKEN_LEN);
    assert_eq!(
        sign(&claims, &uri(ISSUER), key),
        Err(SigningError::OutOfBounds)
    );

    // The limit is exact. Lengthen the audience until the token is exactly
    // MAX_TOKEN_LEN bytes: it is signed and verifies. One byte more is
    // refused.
    let mut aud_len = 100;
    claims.aud = long_uri(aud_len);
    while token_len(&claims) < MAX_TOKEN_LEN {
        aud_len += 1;
        claims.aud = long_uri(aud_len);
    }
    assert_eq!(token_len(&claims), MAX_TOKEN_LEN);
    let token = sign(&claims, &uri(ISSUER), key).unwrap();
    assert_eq!(token.len(), MAX_TOKEN_LEN);
    assert_eq!(
        verify(&token, &pinned(&[key]), NOW).unwrap().into_claims(),
        claims
    );
    claims.aud = long_uri(aud_len + 1);
    assert!(token_len(&claims) > MAX_TOKEN_LEN);
    assert_eq!(
        sign(&claims, &uri(ISSUER), key),
        Err(SigningError::OutOfBounds)
    );
}

/// A signer that names its key by another `kid` than the key's thumbprint.
struct AliasSigner;

impl Signer for AliasSigner {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Es256
    }

    fn key_id(&self) -> KeyId {
        KeyId::parse("alias").unwrap()
    }

    fn public_key(&self) -> PublicKey {
        issuer_key().public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        issuer_key().sign(message)
    }
}

/// Finding 2 of the same read: the service wrote whatever `kid` its signer
/// reported, so a key could be named by an alias.
#[test]
fn a_signer_whose_kid_is_not_its_keys_thumbprint_signs_nothing() {
    assert_eq!(
        sign(&example(), &uri(ISSUER), &AliasSigner),
        Err(SigningError::KeyId)
    );
}

/// Finding 2 again: a revocation names a key by its thumbprint, so the key a
/// token verified under is reported by its thumbprint, whatever `kid` the key
/// was pinned under and the token named.
#[test]
fn a_verified_token_names_its_key_by_the_thumbprint() {
    let key = issuer_key();
    let alias = KeyId::parse("not-the-thumbprint").unwrap();
    let keys = IssuerKeys::uncertified(uri(ISSUER), [(alias.clone(), key.public_key())]).unwrap();
    let header = r#"{"alg":"ES256","kid":"not-the-thumbprint","typ":"at+jwt"}"#;
    let token = forge(header, &payload_text(&example()), key);
    let verified = verify(&token, &keys, NOW).unwrap();
    assert_eq!(verified.key_id(), &key.key_id());
    assert_ne!(verified.key_id(), &alias);
}

/// A signer whose key manager fails in one of the ways it can.
struct FailingSigner(SignError);

impl Signer for FailingSigner {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Es256
    }

    fn key_id(&self) -> KeyId {
        issuer_key().key_id()
    }

    fn public_key(&self) -> PublicKey {
        issuer_key().public_key()
    }

    fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, SignError> {
        Err(self.0)
    }
}

#[test]
fn a_signer_that_fails_is_an_outage_and_never_a_token() {
    for failure in [SignError::Failed, SignError::Denied, SignError::Unavailable] {
        let refused = sign(&example(), &uri(ISSUER), &FailingSigner(failure)).unwrap_err();
        assert_eq!(refused, SigningError::Signer, "{failure:?}");
        assert!(refused.is_dependency_failure());
    }
}

#[test]
fn only_es256_keys_are_pinned_each_key_once_under_one_kid() {
    let key = issuer_key();
    let ed25519 = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let none: Vec<(KeyId, PublicKey)> = Vec::new();
    assert_eq!(
        IssuerKeys::uncertified(uri(ISSUER), none).unwrap_err(),
        PinError::Empty
    );
    assert_eq!(
        IssuerKeys::uncertified(uri(ISSUER), [(ed25519.key_id(), ed25519.public_key())])
            .unwrap_err(),
        PinError::WrongAlgorithm
    );
    let other = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    assert_eq!(
        IssuerKeys::uncertified(
            uri(ISSUER),
            [
                (key.key_id(), key.public_key()),
                (key.key_id(), other.public_key())
            ]
        )
        .unwrap_err(),
        PinError::DuplicateKeyId
    );
    // One key under a second name would be reachable under an alias.
    assert_eq!(
        IssuerKeys::uncertified(
            uri(ISSUER),
            [
                (key.key_id(), key.public_key()),
                (KeyId::parse("alias").unwrap(), key.public_key())
            ]
        )
        .unwrap_err(),
        PinError::DuplicateKey
    );
    let many: Vec<(KeyId, PublicKey)> = (0..=MAX_PINNED_KEYS)
        .map(|_| {
            let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
            (key.key_id(), key.public_key())
        })
        .collect();
    assert_eq!(
        IssuerKeys::uncertified(uri(ISSUER), many.clone()).unwrap_err(),
        PinError::TooMany
    );
    let most = IssuerKeys::uncertified(uri(ISSUER), many[..MAX_PINNED_KEYS].to_vec()).unwrap();
    assert!(most.contains(&many[0].0));
    assert!(!most.contains(&many[MAX_PINNED_KEYS].0));
    assert_eq!(most.issuer(), &uri(ISSUER));
}

#[test]
fn every_refusal_tells_the_caller_only_that_the_token_is_invalid() {
    let all = [
        TokenError::Malformed,
        TokenError::Header,
        TokenError::UnknownKey,
        TokenError::Signature,
        TokenError::Claims(ClaimsError::Shape),
        TokenError::Claims(ClaimsError::Missing("sub")),
        TokenError::Claims(ClaimsError::Malformed("jti")),
        TokenError::WrongIssuer,
        TokenError::OutOfBounds,
        TokenError::NotYetValid,
        TokenError::Expired,
    ];
    for error in all {
        assert_eq!(error.reason(), Reason::InvalidToken, "{error:?}");
        assert_eq!(
            error.refusal(Stage::VerifyTokens),
            Refusal::new(Reason::InvalidToken, Stage::VerifyTokens)
        );
    }
}

// ---------------------------------------------------------------------------
// The Phase 0 token corpus
// ---------------------------------------------------------------------------

fn corpus() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/vectors/token-profile.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn pem_to_der(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    b64_decode_strict(&body).unwrap()
}

fn corpus_keys(corpus: &Value) -> IssuerKeys {
    let pin = &corpus["issuer_pin"];
    assert_eq!(pin["algorithm"], "ES256");
    let key =
        PublicKey::from_spki_der(&pem_to_der(pin["public_key_pem"].as_str().unwrap())).unwrap();
    IssuerKeys::uncertified(
        uri(corpus["registration"]["issuer"].as_str().unwrap()),
        [(KeyId::parse(pin["key_id"].as_str().unwrap()).unwrap(), key)],
    )
    .unwrap()
}

fn compact(vector: &Value) -> String {
    let jws = &vector["jws"];
    ["protected", "payload", "signature"]
        .map(|part| jws[part].as_str().unwrap().to_owned())
        .join(".")
}

/// What the corpus expects of each case, and what this verifier does with it.
///
/// The corpus carries the kernel's identifier shapes (PR 73 re-signed it with
/// them), so `verify` accepts the valid case, and refuses each other case at
/// the check that case exists for. `unregistered-client-id` is the exception
/// by design: its token is well formed and signed by the pinned key, so
/// `verify` accepts it. The corpus expects 401 for it because the client is
/// not registered, and that check is the resource's, after `verify`; this
/// crate does not make it.
const CORPUS: [(&str, u16, Result<(), TokenError>); 20] = [
    ("valid-es256-opaque-subject", 200, Ok(())),
    (
        "missing-client-id",
        401,
        Err(TokenError::Claims(ClaimsError::Missing("client_id"))),
    ),
    (
        "empty-client-id",
        401,
        Err(TokenError::Claims(ClaimsError::Malformed("client_id"))),
    ),
    // Accepted by signature/profile verify; rejected by Gate 2 client registration check.
    ("unregistered-client-id", 401, Ok(())),
    (
        "email-subject",
        401,
        Err(TokenError::Claims(ClaimsError::Malformed("sub"))),
    ),
    (
        "named-subject",
        401,
        Err(TokenError::Claims(ClaimsError::Malformed("sub"))),
    ),
    ("wrong-token-type", 401, Err(TokenError::Header)),
    ("unknown-key-id", 401, Err(TokenError::UnknownKey)),
    ("unpinned-signing-key", 401, Err(TokenError::Signature)),
    (
        "rs256-with-es256-issuer-pin",
        401,
        Err(TokenError::Signature),
    ),
    // TG-AUD-042 expanded negative vectors:
    ("expired", 401, Err(TokenError::Expired)),
    ("overlong-ttl", 401, Err(TokenError::OutOfBounds)),
    ("wrong-issuer", 401, Err(TokenError::WrongIssuer)),
    // Accepted by issuer verify; rejected by Gate 2 audience / cnf / actor / pod_uid binding checks.
    ("wrong-audience", 401, Ok(())),
    ("cnf-mismatch", 401, Ok(())),
    ("wrong-actor", 401, Ok(())),
    ("wrong-pod-uid", 401, Ok(())),
    ("alg-none", 401, Err(TokenError::Malformed)),
    ("hs256-alg-confusion", 401, Err(TokenError::Signature)),
    // The valid token's bytes with the high-S spelling of its signature. The
    // issuer never writes it (`sign_compact` normalises), so the reader refuses it.
    ("high-s-spelling", 401, Err(TokenError::Signature)),
];

#[test]
fn the_corpus_is_replayed_and_each_case_meets_its_own_check() {
    let corpus = corpus();
    assert_eq!(corpus["profile"], "tatarusgate-reference-ingress-token-v1");
    let keys = corpus_keys(&corpus);
    let now = UnixMillis::from_secs(corpus["verify_at"].as_i64().unwrap());
    let registration = &corpus["registration"];
    let peer = b64_decode_strict(
        registration["peer_certificate_der_base64"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let expected_cnf = Confirmation::SvidThumbprint(sha256(&peer));
    let expected_aud = uri(registration["audience"].as_str().unwrap());
    let expected_client = registration["client_id"].as_str().unwrap();
    let expected_actor = registration["actor"].as_str().unwrap();
    let expected_pod = registration["pod_uid"].as_str().unwrap();

    let vectors = corpus["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), CORPUS.len());
    for (vector, (id, http, expected)) in vectors.iter().zip(CORPUS) {
        assert_eq!(vector["id"], id);
        assert_eq!(vector["expected_http"], http, "{id}");
        let verified = verify(&compact(vector), &keys, now);
        assert_eq!(
            verified.as_ref().map(|_| ()).map_err(|&e| e),
            expected,
            "{id}"
        );
        if let Ok(token) = verified {
            let claims = token.claims();
            match id {
                "valid-es256-opaque-subject" => {
                    assert_eq!(claims.client_id.as_str(), expected_client);
                    assert_eq!(claims.aud, expected_aud);
                    assert_eq!(claims.cnf, expected_cnf);
                    assert_eq!(
                        claims.act.as_ref().unwrap().current().as_str(),
                        expected_actor
                    );
                    assert_eq!(claims.pod_uid.as_str(), expected_pod);
                }
                "unregistered-client-id" => assert_ne!(claims.client_id.as_str(), expected_client),
                "wrong-audience" => assert_ne!(claims.aud, expected_aud),
                "cnf-mismatch" => assert_ne!(claims.cnf, expected_cnf),
                "wrong-actor" => assert_ne!(
                    claims.act.as_ref().unwrap().current().as_str(),
                    expected_actor
                ),
                "wrong-pod-uid" => assert_ne!(claims.pod_uid.as_str(), expected_pod),
                other => panic!("unexpected Ok verification for corpus vector {other}"),
            }
        }
    }
}

/// The corpus's payloads with the kernel's shapes of `jti` and `txn`.
/// The corpus's claims, decoded on their own, are its registration's, and
/// each changed case differs from the valid one only in the claim it is
/// about.
#[test]
fn the_corpus_claims_decode_to_its_registration() {
    let corpus = corpus();
    let registration = &corpus["registration"];
    let registered_client = registration["client_id"].as_str().unwrap();
    let vectors = corpus["vectors"].as_array().unwrap();
    let decoded = |id: &str| {
        let vector = vectors.iter().find(|v| v["id"] == id).unwrap();
        let payload = b64url_decode_strict(vector["jws"]["payload"].as_str().unwrap()).unwrap();
        let payload = String::from_utf8(payload).unwrap();
        (
            payload.clone(),
            DelegationClaims::from_json(payload.as_bytes()),
        )
    };

    let (text, valid) = decoded("valid-es256-opaque-subject");
    let valid = valid.unwrap();
    assert_eq!(valid.iss, uri(registration["issuer"].as_str().unwrap()));
    assert_eq!(valid.aud, uri(registration["audience"].as_str().unwrap()));
    assert_eq!(valid.sub.as_str(), registration["subject"]);
    assert_eq!(valid.client_id.as_str(), registered_client);
    assert_eq!(valid.pod_uid.as_str(), registration["pod_uid"]);
    let act = valid.act.as_ref().unwrap();
    assert_eq!(act.current().as_str(), registration["actor"]);
    assert_eq!(act.depth(), 1);
    assert_eq!(valid.exp - valid.iat, 60);
    assert_eq!(valid.hops_left, 0);
    // The certificate thumbprint in cnf is the SHA-256 of the peer's DER.
    let peer = b64_decode_strict(
        registration["peer_certificate_der_base64"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(valid.cnf, Confirmation::SvidThumbprint(sha256(&peer)));
    // The encoder writes the corpus's payload byte for byte.
    assert_eq!(valid.to_json().unwrap(), text.into_bytes());

    for id in [
        "wrong-token-type",
        "unknown-key-id",
        "unpinned-signing-key",
        "rs256-with-es256-issuer-pin",
        "alg-none",
        "hs256-alg-confusion",
    ] {
        assert_eq!(decoded(id).1.unwrap(), valid, "{id}");
    }
    let unregistered = decoded("unregistered-client-id").1.unwrap();
    assert_ne!(unregistered.client_id.as_str(), registered_client);
    assert_eq!(
        decoded("missing-client-id").1,
        Err(ClaimsError::Missing("client_id"))
    );
    assert_eq!(
        decoded("empty-client-id").1,
        Err(ClaimsError::Malformed("client_id"))
    );
    assert_eq!(
        decoded("email-subject").1,
        Err(ClaimsError::Malformed("sub"))
    );
    assert_eq!(
        decoded("named-subject").1,
        Err(ClaimsError::Malformed("sub"))
    );
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

fn uuid(bytes: [u8; 16]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

const SCOPES: [&str; 6] = [
    "ledger:read",
    "ledger:write",
    "ledger:delete",
    "mcp:catalog",
    "files.read",
    "x_y-z",
];

prop_compose! {
    fn arbitrary_claims()(
        user in any::<Option<[u8; 8]>>(),
        client in 0usize..3,
        aud in 0usize..3,
        iat_offset in 0i64..100_000,
        lifetime in 1i64..=60,
        jti in any::<[u8; 16]>(),
        txn in any::<[u8; 16]>(),
        scope_mask in 1u8..64,
        hops_left in 0u8..=3,
        actors in proptest::collection::vec(0usize..12, 0..=MAX_ACTOR_DEPTH),
        dpop in any::<bool>(),
        thumbprint in any::<[u8; 32]>(),
        approval in any::<Option<[u8; 32]>>(),
    ) -> DelegationClaims {
        let names: Vec<&str> = SCOPES
            .iter()
            .enumerate()
            .filter(|(i, _)| scope_mask & (1 << i) != 0)
            .map(|(_, name)| *name)
            .collect();
        let iat = IAT + iat_offset;
        DelegationClaims {
            operation: None,
            iss: uri(ISSUER),
            sub: match user {
                Some(bytes) => Subject::User(UserHandle::from_bytes(bytes)),
                None => Subject::Service(spiffe("nightly-batch")),
            },
            client_id: BackendName::parse(["coordinator", "reconciler", "a1"][client]).unwrap(),
            aud: uri([
                "https://erp-billing.tools.corp.example/mcp",
                "https://models.corp.example/v1",
                "https://agent.corp.example:8443/a2a/v2",
            ][aud]),
            iat,
            exp: iat + lifetime,
            jti: Jti::parse(&uuid(jti)).unwrap(),
            txn: Txn::parse(&format!("del-{}", uuid(txn))).unwrap(),
            scope: Scope::parse(&names.join(" ")).unwrap(),
            hops_left,
            pod_uid: PodUid::parse(&uuid(jti)).unwrap(),
            cnf: if dpop {
                Confirmation::DpopThumbprint(Sha256Digest::from_bytes(thumbprint))
            } else {
                Confirmation::SvidThumbprint(Sha256Digest::from_bytes(thumbprint))
            },
            act: ActorChain::from_actors(
                actors.iter().map(|n| spiffe(&format!("agent-{n}"))).collect(),
            ),
            approval: approval.map(Sha256Digest::from_bytes),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Every claim set the platform can mint encodes to one payload that
    /// decodes to it again, and signs to a token that verifies to it at any
    /// moment of its life and at no moment after.
    #[test]
    fn every_mintable_token_round_trips(claims in arbitrary_claims(), at in 0i64..=60) {
        let text = claims.to_json().unwrap();
        prop_assert_eq!(DelegationClaims::from_json(&text).unwrap(), claims.clone());
        let key = issuer_key();
        let token = sign(&claims, &uri(ISSUER), key).unwrap();
        let keys = pinned(&[key]);
        let moment = UnixMillis((claims.iat + at) * 1000);
        let verified = verify(&token, &keys, moment);
        if claims.iat + at < claims.exp {
            prop_assert_eq!(verified.unwrap().into_claims(), claims);
        } else {
            prop_assert_eq!(verified, Err(TokenError::Expired));
        }
    }

    /// Whatever the length of the identities and the audience, a token the
    /// service signs is one every reader accepts, and the service refuses
    /// only a token that would be too long to read.
    #[test]
    fn every_signed_token_fits_and_verifies(
        actors in proptest::collection::vec(43usize..=2048, 0..=MAX_ACTOR_DEPTH),
        aud_len in 40usize..=2040,
    ) {
        let mut claims = example();
        claims.act = ActorChain::from_actors(
            actors.iter().enumerate().map(|(i, len)| long_spiffe(i, *len)).collect(),
        );
        claims.aud = long_uri(aud_len);
        match sign(&claims, &uri(ISSUER), issuer_key()) {
            Ok(token) => {
                prop_assert!(token.len() <= MAX_TOKEN_LEN);
                let verified = verify(&token, &pinned(&[issuer_key()]), NOW).unwrap();
                prop_assert_eq!(verified.into_claims(), claims);
            }
            Err(error) => {
                prop_assert_eq!(error, SigningError::OutOfBounds);
                prop_assert!(token_len(&claims) > MAX_TOKEN_LEN);
            }
        }
    }

    /// Flipping any one byte of a signed token never yields a token that
    /// verifies to different claims.
    #[test]
    fn a_changed_byte_never_verifies_to_other_claims(claims in arbitrary_claims(), index in any::<usize>(), flip in 1u8..=255) {
        let key = issuer_key();
        let token = sign(&claims, &uri(ISSUER), key).unwrap();
        let mut bytes = token.into_bytes();
        let index = index % bytes.len();
        bytes[index] ^= flip;
        if let Ok(changed) = String::from_utf8(bytes) {
            let moment = UnixMillis(claims.iat * 1000);
            if let Ok(verified) = verify(&changed, &pinned(&[key]), moment) {
                prop_assert_eq!(verified.into_claims(), claims);
            }
        }
    }
}

/// `verify` reads exactly `MAX_TOKEN_LEN` bytes: a correctly signed token of
/// that length is accepted and one of a byte more is not. The payload is
/// padded with trailing spaces, which `verify` accepts, so the claims stay
/// the same. Base64 skips every fourth length for one payload, so a few
/// scopes are tried until both lengths are reached.
#[test]
fn verify_reads_exactly_the_limit() {
    let key = issuer_key();
    let header = header_for(key);
    let mut at_limit = None;
    let mut over = None;
    for scope_text in [
        "ledger:read",
        "ledger:read ledger:write",
        "ledger:admin",
        "a:b",
    ] {
        let mut claims = example();
        claims.scope = Scope::parse(scope_text).unwrap();
        let base = payload_text(&claims);
        for pad in 0..6500 {
            let payload = format!("{base}{}", " ".repeat(pad));
            let token = sign_compact(header.as_bytes(), payload.as_bytes(), key).unwrap();
            if token.len() == MAX_TOKEN_LEN {
                at_limit.get_or_insert(token);
            } else if token.len() == MAX_TOKEN_LEN + 1 {
                over.get_or_insert(token);
            }
        }
        if at_limit.is_some() && over.is_some() {
            break;
        }
    }
    let (at_limit, over) = (at_limit.unwrap(), over.unwrap());
    assert!(verify(&at_limit, &pinned(&[key]), NOW).is_ok());
    assert_eq!(
        verify(&over, &pinned(&[key]), NOW).err(),
        Some(TokenError::Malformed)
    );
}

/// The order of the P-256 base point, big-endian (SEC 2, section 2.4.2).
const P256_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// Replaces `s` with `n - s` in a 64-byte `r || s` signature. The result
/// verifies for the same message and key, and anyone can compute it from a
/// signature they have seen, without the private key.
fn negate_s(signature: &mut [u8]) {
    assert_eq!(signature.len(), 64);
    let mut borrow = 0u16;
    for (n, s) in P256_ORDER
        .iter()
        .rev()
        .zip(signature[32..].iter_mut().rev())
    {
        let have = u16::from(*n);
        let need = u16::from(*s) + borrow;
        if have >= need {
            *s = u8::try_from(have - need).unwrap();
            borrow = 0;
        } else {
            *s = u8::try_from(have + 256 - need).unwrap();
            borrow = 1;
        }
    }
    assert_eq!(borrow, 0, "s was not below the group order");
}

/// The other spelling of an ES256 token: the same header and payload under
/// the signature `(r, n - s)`.
fn other_spelling(token: &str) -> String {
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let mut signature = b64url_decode_strict(signature).unwrap();
    negate_s(&mut signature);
    format!("{signed}.{}", b64url_encode(&signature))
}

/// A signer that hands back the high spelling of every signature, as a key
/// manager or an HSM is free to do: ECDSA does not say which of the two a
/// signer returns.
struct HighSpelling<'a>(&'a SigningKey);

impl Signer for HighSpelling<'_> {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }

    fn key_id(&self) -> KeyId {
        self.0.key_id()
    }

    fn public_key(&self) -> PublicKey {
        self.0.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        // `SigningKey` returns the low spelling, so its negation is the high one.
        let mut signature = self.0.sign(message)?;
        negate_s(&mut signature);
        Ok(signature)
    }
}

// T-001 (known limit C1). A delegation token is minted by this product, so it
// has one spelling: the verifier refuses the second, which an observer can
// compute from a token it has seen.
#[test]
fn the_second_spelling_of_a_minted_tokens_signature_is_refused() {
    let key = issuer_key();
    let keys = pinned(&[key]);
    let token = sign(&example(), &uri(ISSUER), key).unwrap();
    verify(&token, &keys, NOW).unwrap();

    let twin = other_spelling(&token);
    assert_ne!(twin, token);
    // The twin is a valid ECDSA signature over the same bytes: only the rule
    // on the spelling stands between it and acceptance.
    let (signed, signature) = twin.rsplit_once('.').unwrap();
    key.public_key()
        .verify(signed.as_bytes(), &b64url_decode_strict(signature).unwrap())
        .unwrap();
    assert_eq!(verify(&twin, &keys, NOW), Err(TokenError::Signature));
}

// The rule above is only safe if every token the product mints carries the
// low spelling, whichever `Signer` made the signature. Without that, about
// half the tokens of a key held in a key manager would be refused.
#[test]
fn a_signer_that_returns_the_high_spelling_still_mints_a_token_that_verifies() {
    let key = issuer_key();
    let keys = pinned(&[key]);
    for _ in 0..8 {
        let token = sign(&example(), &uri(ISSUER), &HighSpelling(key)).unwrap();
        verify(&token, &keys, NOW).unwrap();
        // And its other spelling is the one that is refused.
        assert_eq!(
            verify(&other_spelling(&token), &keys, NOW),
            Err(TokenError::Signature)
        );
    }
}

#[test]
fn operation_envelope_is_signed_and_its_policy_versions_are_unambiguous() {
    use tatarus_core::{Namespace, OperationId, ToolName};
    use tatarus_token::OperationEnvelope;

    let mut claims = example();
    claims.operation = Some(OperationEnvelope {
        operation_id: OperationId::from_random([4; 16]),
        request_digest: sha256(b"call"),
        intent_digest: sha256(b"attested WAL record"),
        backend: BackendName::parse("erp").unwrap(),
        tool: ToolName::parse("ledger.read").unwrap(),
        tool_pin: sha256(b"definition"),
        registry_version: 24,
        policy_bundle_versions: [(Namespace::parse("platform").unwrap(), 42)].into(),
        expected_preview: None,
    });
    let token = sign(&claims, &claims.iss, issuer_key()).unwrap();
    let keys = pinned(&[issuer_key()]);
    assert_eq!(verify(&token, &keys, NOW).unwrap().claims(), &claims);
    let payload = payload_text(&claims);
    let duplicate = replace_once(
        &payload,
        r#""platform":42"#,
        r#""platform":7,"platform":42"#,
    );
    assert_eq!(
        DelegationClaims::from_json(duplicate.as_bytes()),
        Err(ClaimsError::Shape)
    );
    let null = replace_once(
        &payload,
        r#""registry_version":24"#,
        r#""registry_version":24,"expected_preview":null"#,
    );
    assert_eq!(
        DelegationClaims::from_json(null.as_bytes()),
        Err(ClaimsError::Shape)
    );

    let (header, tail) = token.split_once('.').unwrap();
    let (_, signature) = tail.split_once('.').unwrap();
    let changed = replace_once(
        &payload,
        r#""registry_version":24"#,
        r#""registry_version":25"#,
    );
    let altered = format!("{header}.{}.{signature}", b64url_encode(changed.as_bytes()));
    assert_eq!(
        verify(&altered, &keys, NOW).unwrap_err(),
        TokenError::Signature
    );

    // A precondition belongs to a verified approval. A reader must never
    // honor a naked preview, even when signed by an otherwise trusted key.
    claims.operation.as_mut().unwrap().expected_preview = Some(sha256(b"preview"));
    assert!(sign(&claims, &claims.iss, issuer_key()).is_err());
    claims.approval = Some(sha256(b"approved subject H"));
    let approved = sign(&claims, &claims.iss, issuer_key()).unwrap();
    assert_eq!(verify(&approved, &keys, NOW).unwrap().claims(), &claims);
}

#[test]
fn positional_json_arrays_are_rejected_for_payload_and_nested_objects() {
    use tatarus_core::{Namespace, OperationId, ToolName};
    use tatarus_token::{ActorChain, OperationEnvelope};

    let mut base = example();
    base.act = Some(
        ActorChain::new(
            tatarus_core::SpiffeId::parse("spiffe://prod.corp.example/ns/agents/sa/first").unwrap(),
        )
        .nest_under(
            tatarus_core::SpiffeId::parse("spiffe://prod.corp.example/ns/agents/sa/second")
                .unwrap(),
        )
        .unwrap(),
    );
    let op = OperationEnvelope {
        operation_id: OperationId::from_random([9; 16]),
        request_digest: sha256(b"req"),
        intent_digest: sha256(b"intent"),
        backend: BackendName::parse("erp").unwrap(),
        tool: ToolName::parse("ledger.read").unwrap(),
        tool_pin: sha256(b"pin"),
        registry_version: 7,
        policy_bundle_versions: [(Namespace::parse("platform").unwrap(), 1)].into(),
        expected_preview: None,
    };
    base.operation = Some(op.clone());

    // Valid object round-trips cleanly.
    let valid_bytes = base.to_json().unwrap();
    assert_eq!(DelegationClaims::from_json(&valid_bytes).unwrap(), base);
    let valid_op_json = serde_json::to_string(&op).unwrap();
    assert_eq!(
        serde_json::from_str::<OperationEnvelope>(&valid_op_json).unwrap(),
        op
    );

    // Top-level positional array is rejected.
    assert_eq!(
        DelegationClaims::from_json(br#"[]"#),
        Err(ClaimsError::Shape)
    );
    let positional_payload = serde_json::to_vec(&serde_json::json!([
        base.iss.as_str(),
        base.aud.as_str(),
        base.sub.as_str(),
        base.client_id.as_str(),
        base.iat,
        base.exp,
        base.jti.as_str(),
        base.txn.as_str(),
        base.scope.to_claim(),
        base.hops_left,
        base.pod_uid.as_str(),
        null,
        [b64url_encode(&[7; 32]), null],
        null,
        null
    ]))
    .unwrap();
    assert_eq!(
        DelegationClaims::from_json(&positional_payload),
        Err(ClaimsError::Shape)
    );

    // Direct OperationEnvelope deserialization from a positional array is rejected.
    let op_array = serde_json::json!([
        op.operation_id.as_str(),
        op.request_digest.to_hex(),
        op.intent_digest.to_hex(),
        op.backend.as_str(),
        op.tool.as_str(),
        op.tool_pin.to_hex(),
        op.registry_version,
        {"platform": 1},
        null
    ]);
    assert!(serde_json::from_value::<OperationEnvelope>(op_array.clone()).is_err());

    // Nested `cnf`, `act`, inner `act.act`, and `operation` arrays are rejected.
    let valid_val: serde_json::Value = serde_json::from_slice(&valid_bytes).unwrap();

    let mut bad_cnf = valid_val.clone();
    bad_cnf["cnf"] = serde_json::json!([b64url_encode(&[7; 32]), null]);
    assert_eq!(
        DelegationClaims::from_json(&serde_json::to_vec(&bad_cnf).unwrap()),
        Err(ClaimsError::Shape)
    );

    let mut bad_act = valid_val.clone();
    bad_act["act"] = serde_json::json!(["spiffe://prod.corp.example/ns/agents/sa/second", null]);
    assert_eq!(
        DelegationClaims::from_json(&serde_json::to_vec(&bad_act).unwrap()),
        Err(ClaimsError::Shape)
    );

    let mut bad_inner_act = valid_val.clone();
    bad_inner_act["act"] = serde_json::json!({
        "sub": "spiffe://prod.corp.example/ns/agents/sa/second",
        "act": ["spiffe://prod.corp.example/ns/agents/sa/first", null]
    });
    assert_eq!(
        DelegationClaims::from_json(&serde_json::to_vec(&bad_inner_act).unwrap()),
        Err(ClaimsError::Shape)
    );

    let mut bad_op = valid_val;
    bad_op["operation"] = op_array;
    assert_eq!(
        DelegationClaims::from_json(&serde_json::to_vec(&bad_op).unwrap()),
        Err(ClaimsError::Shape)
    );
}
