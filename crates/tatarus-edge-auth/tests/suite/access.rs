//! Gate 2: the access token, checked as RFC 9068 asks.

use serde_json::{Value, json};
use tatarus_core::UnixMillis;
use tatarus_crypto::b64url_encode;
use tatarus_edge_auth::{EdgeConfig, MAX_TOKEN_LEN, TokenRefusal, verify_access_token};

use crate::common::*;

fn check(token: &str) -> Result<(), TokenRefusal> {
    verify_access_token(token, &config(), now()).map(|_| ())
}

fn check_at(token: &str, at: UnixMillis) -> Result<(), TokenRefusal> {
    verify_access_token(token, &config(), at).map(|_| ())
}

fn okta_with(edit: impl FnOnce(&mut Value)) -> String {
    let mut claims = claims(OKTA);
    edit(&mut claims);
    okta_token(&claims)
}

fn okta_header_with(edit: impl FnOnce(&mut Value)) -> String {
    let mut header = header_for(&keys().okta_1);
    edit(&mut header);
    sign_jwt(&header, &claims(OKTA), &keys().okta_1)
}

#[test]
fn a_token_from_either_issuer_passes_and_reports_its_claims() {
    let config = config();
    let token = okta_token(&claims(OKTA));
    let verified = verify_access_token(&token, &config, now()).unwrap();
    assert_eq!(verified.issuer().issuer(), OKTA);
    assert_eq!(verified.subject(), "00u1a2b3c4d5e6f7g8h9");
    assert_eq!(verified.client_id(), "mcp-desktop");
    assert_eq!(verified.session_id(), Some("sid-1"));
    assert_eq!(verified.issued_at(), secs(-10));
    assert_eq!(verified.expires_at(), secs(290));
    assert_eq!(verified.auth_time(), None);
    assert_eq!(verified.bound_key(), None);
    // The subject is personal data: Debug prints its length only.
    assert!(!format!("{verified:?}").contains("00u1a2b3c4d5e6f7g8h9"));

    // The second pinned key of issuer A, chosen by its kid.
    let rotated = sign_jwt(&header_for(&keys().okta_2), &claims(OKTA), &keys().okta_2);
    assert_eq!(check(&rotated), Ok(()));

    // Issuer B pins one key without a kid; a kid in the header changes
    // nothing.
    assert_eq!(check(&keycloak_token(&claims(KEYCLOAK))), Ok(()));
    let mut header = header_for(&keys().keycloak);
    header["kid"] = json!("anything");
    assert_eq!(
        check(&sign_jwt(&header, &claims(KEYCLOAK), &keys().keycloak)),
        Ok(())
    );
}

#[test]
fn only_a_token_typed_at_jwt_is_an_access_token() {
    for typ in ["at+jwt", "AT+JWT", "application/at+jwt"] {
        let token = okta_header_with(|header| header["typ"] = json!(typ));
        assert_eq!(check(&token), Ok(()), "{typ}");
    }
    for typ in ["JWT", "jwt", "secevent+jwt", "dpop+jwt", "at+jwt;x", ""] {
        let token = okta_header_with(|header| header["typ"] = json!(typ));
        assert_eq!(check(&token), Err(TokenRefusal::NotTyped), "{typ}");
    }
    let untyped = okta_header_with(|header| {
        header.as_object_mut().unwrap().remove("typ");
    });
    assert_eq!(check(&untyped), Err(TokenRefusal::NotTyped));
    let not_text = okta_header_with(|header| header["typ"] = json!(null));
    assert_eq!(check(&not_text), Err(TokenRefusal::MalformedHeader));

    // An ID token: same issuer, same keys, typed JWT, addressed to the
    // client. Refused for its type before its audience is read.
    let mut id_claims = claims(OKTA);
    id_claims["aud"] = json!("mcp-desktop");
    id_claims["nonce"] = json!("n-0S6_WzA2Mj");
    let mut id_header = header_for(&keys().okta_1);
    id_header["typ"] = json!("JWT");
    assert_eq!(
        check(&sign_jwt(&id_header, &id_claims, &keys().okta_1)),
        Err(TokenRefusal::NotTyped)
    );
}

#[test]
fn the_algorithm_is_the_pinned_keys_and_the_signature_must_verify() {
    // The header names another algorithm than the pinned RSA key's.
    let es_named = okta_header_with(|header| header["alg"] = json!("ES256"));
    assert_eq!(check(&es_named), Err(TokenRefusal::AlgorithmNotPinned));

    // HS256 keyed with public material: the classic confusion.
    let header = json!({"alg": "HS256", "typ": "at+jwt", "kid": "okta-1"});
    let token = sign_jwt(&header, &claims(OKTA), &keys().okta_1);
    assert_eq!(check(&token), Err(TokenRefusal::AlgorithmNotPinned));

    // `none`, with and without a signature segment.
    let header = json!({"alg": "none", "typ": "at+jwt", "kid": "okta-1"});
    let unsigned = format!(
        "{}.{}.",
        b64url_encode(header.to_string().as_bytes()),
        b64url_encode(claims(OKTA).to_string().as_bytes())
    );
    assert_eq!(check(&unsigned), Err(TokenRefusal::NotCompact));
    let token = sign_jwt(&header, &claims(OKTA), &keys().okta_1);
    assert_eq!(check(&token), Err(TokenRefusal::AlgorithmNotPinned));

    // A key no configuration pins, under a pinned kid. The signature is
    // checked first, under the pinned key, and fails.
    let forged = sign_jwt(&header_for(stranger()), &claims(OKTA), stranger());
    assert_eq!(check(&forged), Err(TokenRefusal::BadSignature));
    let mut header = header_for(stranger());
    header["alg"] = json!("RS256");
    assert_eq!(
        check(&sign_jwt(&header, &claims(OKTA), stranger())),
        Err(TokenRefusal::BadSignature)
    );

    // Issuer A's second key signs, but the header names the first.
    let mut header = header_for(&keys().okta_2);
    header["kid"] = json!("okta-1");
    assert_eq!(
        check(&sign_jwt(&header, &claims(OKTA), &keys().okta_2)),
        Err(TokenRefusal::BadSignature)
    );

    // Critical extensions are refused.
    let critical = okta_header_with(|header| {
        header["crit"] = json!(["exp"]);
        header["exp"] = json!(1);
    });
    assert_eq!(check(&critical), Err(TokenRefusal::CriticalHeader));
}

#[test]
fn the_kid_chooses_among_several_keys_and_must_name_one() {
    let unnamed = okta_header_with(|header| {
        header.as_object_mut().unwrap().remove("kid");
    });
    assert_eq!(check(&unnamed), Err(TokenRefusal::KidMissing));
    let unknown = okta_header_with(|header| header["kid"] = json!("okta-3"));
    assert_eq!(check(&unknown), Err(TokenRefusal::KeyNotPinned));
    let not_text = okta_header_with(|header| header["kid"] = json!(1));
    assert_eq!(check(&not_text), Err(TokenRefusal::MalformedHeader));
    let twice = sign_raw(
        br#"{"alg":"RS256","typ":"at+jwt","kid":"okta-1","kid":"okta-2"}"#,
        claims(OKTA).to_string().as_bytes(),
        &keys().okta_1,
    );
    assert_eq!(check(&twice), Err(TokenRefusal::MalformedHeader));
}

#[test]
fn the_issuer_must_be_configured_and_named_once() {
    let unknown = okta_with(|claims| claims["iss"] = json!("https://evil.example"));
    assert_eq!(check(&unknown), Err(TokenRefusal::UnknownIssuer));
    let near = okta_with(|claims| claims["iss"] = json!(format!("{OKTA}/")));
    assert_eq!(check(&near), Err(TokenRefusal::UnknownIssuer));
    let missing = okta_with(|claims| {
        claims.as_object_mut().unwrap().remove("iss");
    });
    assert_eq!(check(&missing), Err(TokenRefusal::MalformedClaims));
    let text = claims(OKTA).to_string();
    let twice = text.replacen(
        &format!(r#""iss":"{OKTA}""#),
        &format!(r#""iss":"{OKTA}","iss":"{KEYCLOAK}""#),
        1,
    );
    assert_ne!(twice, text);
    let token = sign_raw(
        header_for(&keys().okta_1).to_string().as_bytes(),
        twice.as_bytes(),
        &keys().okta_1,
    );
    assert_eq!(check(&token), Err(TokenRefusal::MalformedClaims));

    // Issuer B's key cannot sign for issuer A: the iss chooses A's keys.
    let crossed = keycloak_token(&claims(OKTA));
    assert_eq!(check(&crossed), Err(TokenRefusal::KidMissing));
    let mut header = header_for(&keys().keycloak);
    header["kid"] = json!("okta-1");
    assert_eq!(
        check(&sign_jwt(&header, &claims(OKTA), &keys().keycloak)),
        Err(TokenRefusal::BadSignature)
    );
}

#[test]
fn the_audience_is_this_resource_alone() {
    let ok = okta_with(|claims| claims["aud"] = json!([RESOURCE]));
    assert_eq!(check(&ok), Ok(()));
    for aud in [
        json!(null),
        json!([]),
        json!([RESOURCE, "https://other.example"]),
        json!([RESOURCE, RESOURCE]),
        json!("https://other.example/mcp"),
        json!("https://gate.example/mcp/"),
        json!("https://GATE.example/mcp"),
        json!("https://gate.example:443/mcp"),
        json!("https://gate.example/mcp/tools"),
        json!("mcp-desktop"),
    ] {
        let token = okta_with(|claims| claims["aud"] = aud.clone());
        let expected = if aud.is_null() {
            Err(TokenRefusal::MalformedClaims)
        } else {
            Err(TokenRefusal::WrongAudience)
        };
        assert_eq!(check(&token), expected, "{aud}");
    }
    let missing = okta_with(|claims| {
        claims.as_object_mut().unwrap().remove("aud");
    });
    assert_eq!(check(&missing), Err(TokenRefusal::WrongAudience));
}

#[test]
fn expiry_and_issue_times_hold_within_the_leeway() {
    // `exp` gets no leeway by default: the token is good up to the last
    // millisecond before it and refused from `exp` itself on.
    let token = okta_token(&claims(OKTA)); // exp = now + 290
    assert_eq!(check_at(&token, secs(289)), Ok(()));
    assert_eq!(
        check_at(&token, UnixMillis(secs(290).as_millis() - 1)),
        Ok(())
    );
    assert_eq!(check_at(&token, secs(290)), Err(TokenRefusal::Expired));
    assert_eq!(check_at(&token, secs(291)), Err(TokenRefusal::Expired));
    assert_eq!(check_at(&token, secs(349)), Err(TokenRefusal::Expired));

    // iat may be ahead of the clock by the leeway, and no more: a provider
    // whose clock runs a second fast is not refused.
    let ahead = |by: i64| {
        okta_with(|claims| {
            claims["iat"] = json!(NOW_SECS + by);
            claims["exp"] = json!(NOW_SECS + 600);
        })
    };
    assert_eq!(check(&ahead(1)), Ok(()));
    assert_eq!(check(&ahead(30)), Ok(()));
    assert_eq!(check(&ahead(31)), Err(TokenRefusal::IssuedInFuture));
    // To the millisecond: an `iat` exactly the leeway ahead is taken, and
    // one millisecond further ahead (a clock one millisecond earlier) is not.
    let exactly = ahead(30);
    assert_eq!(check_at(&exactly, secs(0)), Ok(()));
    assert_eq!(
        check_at(&exactly, UnixMillis(secs(0).as_millis() + 1)),
        Ok(())
    );
    assert_eq!(
        check_at(&exactly, UnixMillis(secs(0).as_millis() - 1)),
        Err(TokenRefusal::IssuedInFuture)
    );

    // nbf at most a leeway ahead.
    let nbf = |offset: i64| okta_with(|claims| claims["nbf"] = json!(NOW_SECS + offset));
    assert_eq!(check(&nbf(1)), Ok(()));
    assert_eq!(check(&nbf(30)), Ok(()));
    assert_eq!(check(&nbf(31)), Err(TokenRefusal::NotYetValid));

    // exp after iat, and no longer after it than the issuer may issue: an
    // hour by default (issuer A sets nothing), to the second.
    let backwards = okta_with(|claims| claims["exp"] = json!(NOW_SECS - 10));
    assert_eq!(check(&backwards), Err(TokenRefusal::MalformedClaims));
    let hour = okta_with(|claims| claims["exp"] = json!(NOW_SECS - 10 + 3600));
    assert_eq!(check(&hour), Ok(()));
    let longer = okta_with(|claims| claims["exp"] = json!(NOW_SECS - 10 + 3601));
    assert_eq!(check(&longer), Err(TokenRefusal::LifetimeTooLong));
    let day = okta_with(|claims| claims["exp"] = json!(NOW_SECS - 10 + 86_400));
    assert_eq!(check(&day), Err(TokenRefusal::LifetimeTooLong));
    let mut keycloak = claims(KEYCLOAK);
    keycloak["exp"] = json!(NOW_SECS - 10 + 3601);
    assert_eq!(
        check(&keycloak_token(&keycloak)),
        Err(TokenRefusal::LifetimeTooLong)
    );

    // A fractional NumericDate is read toward the past.
    let fractional = okta_with(|claims| claims["exp"] = json!(f64::from(1_800_000_290_u32) + 0.9));
    let verified_at = verify_access_token(&fractional, &config(), now())
        .unwrap()
        .expires_at();
    assert_eq!(verified_at, secs(290));

    // auth_time may not be in the future either.
    let signed_in_later = okta_with(|claims| claims["auth_time"] = json!(NOW_SECS + 31));
    assert_eq!(check(&signed_in_later), Err(TokenRefusal::IssuedInFuture));
}

#[test]
fn a_configured_leeway_replaces_the_default() {
    // The leeway is for `iat`, `nbf` and `auth_time` only; configuring it
    // away refuses a token dated a second ahead, and changes nothing for
    // `exp`.
    let mut spec = spec();
    spec.leeway = Some(std::time::Duration::ZERO);
    let strict = EdgeConfig::new(spec).unwrap();
    assert_eq!(strict.leeway(), std::time::Duration::ZERO);
    let ahead = okta_with(|claims| {
        claims["iat"] = json!(NOW_SECS + 1);
        claims["exp"] = json!(NOW_SECS + 600);
    });
    assert_eq!(
        verify_access_token(&ahead, &strict, now()).err(),
        Some(TokenRefusal::IssuedInFuture)
    );
    assert!(verify_access_token(&ahead, &config(), now()).is_ok());
    let token = okta_token(&claims(OKTA));
    assert!(verify_access_token(&token, &strict, secs(289)).is_ok());
    assert_eq!(
        verify_access_token(&token, &strict, secs(290)).err(),
        Some(TokenRefusal::Expired)
    );
}

#[test]
fn an_expiry_leeway_is_none_by_default_configurable_and_capped() {
    use std::time::Duration;
    use tatarus_edge_auth::{ConfigError, DEFAULT_EXP_LEEWAY, MAX_EXP_LEEWAY, MAX_LEEWAY};

    assert_eq!(DEFAULT_EXP_LEEWAY, Duration::ZERO);
    assert_eq!(config().exp_leeway(), Duration::ZERO);
    let token = okta_token(&claims(OKTA)); // exp = now + 290

    // The most that can be configured: the token outlives `exp` by exactly
    // that much and not a millisecond more.
    let mut capped = spec();
    capped.exp_leeway = Some(MAX_EXP_LEEWAY);
    let lenient = EdgeConfig::new(capped).unwrap();
    assert_eq!(lenient.exp_leeway(), MAX_EXP_LEEWAY);
    assert!(verify_access_token(&token, &lenient, secs(290)).is_ok());
    assert!(verify_access_token(&token, &lenient, secs(319)).is_ok());
    assert_eq!(
        verify_access_token(&token, &lenient, secs(320)).err(),
        Some(TokenRefusal::Expired)
    );

    // One millisecond over the cap is refused at load, so the minute of
    // grace the old default gave cannot be configured back.
    let mut over = spec();
    over.exp_leeway = Some(MAX_EXP_LEEWAY + Duration::from_millis(1));
    assert_eq!(EdgeConfig::new(over).unwrap_err(), ConfigError::ExpLeeway);
    let mut minute = spec();
    minute.exp_leeway = Some(Duration::from_secs(60));
    assert_eq!(EdgeConfig::new(minute).unwrap_err(), ConfigError::ExpLeeway);

    // The other leeway does not reach `exp`: five minutes of it leave an
    // expired token refused.
    let mut wide = spec();
    wide.leeway = Some(MAX_LEEWAY);
    let generous = EdgeConfig::new(wide).unwrap();
    assert_eq!(
        verify_access_token(&token, &generous, secs(290)).err(),
        Some(TokenRefusal::Expired)
    );
}

#[test]
fn required_claims_are_present_once_with_their_types() {
    for name in ["sub", "client_id", "jti", "exp", "iat"] {
        let token = okta_with(|claims| {
            claims.as_object_mut().unwrap().remove(name);
        });
        assert_eq!(check(&token), Err(TokenRefusal::MalformedClaims), "{name}");
        let token = okta_with(|claims| claims[name] = json!(null));
        assert_eq!(check(&token), Err(TokenRefusal::MalformedClaims), "{name}");
    }
    for (name, value) in [
        ("sub", json!("")),
        ("sub", json!("a\nb")),
        ("sub", json!("x".repeat(1025))),
        ("client_id", json!("")),
        ("client_id", json!(7)),
        ("jti", json!("x".repeat(257))),
        ("jti", json!("a\u{0}b")),
        ("sid", json!("")),
        ("sid", json!(null)),
        ("sid", json!(["s"])),
        ("exp", json!("1800000290")),
        ("exp", json!(1e300)),
        ("iat", json!(true)),
        ("nbf", json!("0")),
        ("auth_time", json!({})),
    ] {
        let token = okta_with(|claims| claims[name] = value.clone());
        assert_eq!(
            check(&token),
            Err(TokenRefusal::MalformedClaims),
            "{name} = {value}"
        );
    }
    // A claims object, not anything else.
    let array = sign_raw(
        header_for(&keys().okta_1).to_string().as_bytes(),
        br#"["https://acme.okta.example/oauth2/default"]"#,
        &keys().okta_1,
    );
    assert_eq!(check(&array), Err(TokenRefusal::MalformedClaims));
    // Claims this resource does not read do not matter, whatever their type.
    let extra = okta_with(|claims| {
        claims["scope"] = json!(["a", "b"]);
        claims["groups"] = json!(null);
        claims["typ"] = json!("Bearer");
    });
    assert_eq!(check(&extra), Ok(()));
}

#[test]
fn a_binding_is_one_dpop_thumbprint_or_the_token_is_refused() {
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let config = config();
    let verified = verify_access_token(&token, &config, now()).unwrap();
    assert_eq!(verified.bound_key(), Some(client.jkt().as_str()));

    for cnf in [
        json!({"x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"}),
        json!({"jkt": client.jkt(), "x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"}),
        json!({"jwk": {"kty": "EC"}}),
        json!({"jkt": "short"}),
        json!({"jkt": format!("{}=", client.jkt())}),
        json!({"jkt": 1}),
        json!({}),
    ] {
        let token = okta_with(|claims| claims["cnf"] = cnf.clone());
        assert_eq!(
            check(&token),
            Err(TokenRefusal::UnsupportedBinding),
            "{cnf}"
        );
    }
    for cnf in [json!("jkt"), json!(null), json!([client.jkt()])] {
        let token = okta_with(|claims| claims["cnf"] = cnf.clone());
        assert_eq!(check(&token), Err(TokenRefusal::MalformedClaims), "{cnf}");
    }
}

#[test]
fn malformed_and_oversized_tokens_are_not_compact() {
    let token = okta_token(&claims(OKTA));
    for bad in [
        String::new(),
        "a.b".to_owned(),
        format!("{token}.x.y"),
        format!("{token}="),
        token.replacen('.', "..", 1),
        format!(" {token}"),
    ] {
        assert_eq!(check(&bad), Err(TokenRefusal::NotCompact), "{bad}");
    }
    let long = okta_with(|claims| claims["pad"] = json!("x".repeat(MAX_TOKEN_LEN)));
    assert!(long.len() > MAX_TOKEN_LEN);
    assert_eq!(check(&long), Err(TokenRefusal::NotCompact));
    // A changed payload breaks the signature.
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    let mut claims = claims(OKTA);
    claims["sub"] = json!("someone-else");
    parts[1] = b64url_encode(claims.to_string().as_bytes());
    assert_eq!(check(&parts.join(".")), Err(TokenRefusal::BadSignature));
}
