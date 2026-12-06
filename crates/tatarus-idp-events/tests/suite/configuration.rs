//! Configuration that could not be enforced is refused when it is built.

use std::time::Duration;

use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_idp_events::event_types::CAEP_SESSION_REVOKED;
use tatarus_idp_events::{
    Cause, ConfigError, IssuerKey, IssuerName, IssuerSpec, MAX_FUTURE_SKEW, MAX_ISSUERS,
    MAX_MAX_AGE, MIN_MAX_AGE, PinnedKey, ReceiverConfig,
};

use crate::common::*;

fn refused(issuers: Vec<IssuerSpec>) -> ConfigError {
    ReceiverConfig::new(AUDIENCE, issuers).unwrap_err()
}

#[test]
fn the_test_configuration_is_accepted() {
    let config = config();
    assert_eq!(config.audience(), AUDIENCE);
    let okta = config.issuer(OKTA).unwrap();
    assert_eq!(okta.name().as_str(), "okta-prod");
    assert_eq!(okta.tenant().as_str(), OKTA_TENANT);
    assert_eq!(okta.max_age(), Duration::from_secs(86_400));
    assert_eq!(okta.writes_per_minute(), 600);
    assert!(okta.speaks_for(OKTA_USERS));
    assert!(!okta.speaks_for(OKTA));
    assert_eq!(
        okta.cause_of(CAEP_SESSION_REVOKED),
        Some(Cause::SessionRevoked)
    );
    assert_eq!(okta.cause_of("urn:other"), None);
    assert!(config.issuer("https://acme.okta.example/").is_none());
    assert_eq!(
        config.issuer(ENTRA).unwrap().max_age(),
        Duration::from_secs(600)
    );
}

#[test]
fn an_issuer_name_is_an_rfc_1123_label() {
    for good in ["a", "okta-prod", "entra-globex-2", "0", &"a".repeat(63)] {
        assert_eq!(IssuerName::parse(good).unwrap().as_str(), good, "{good}");
    }
    for bad in [
        "",
        "-okta",
        "okta-",
        "Okta",
        "okta_prod",
        "okta prod",
        "okta.prod",
        "ökta",
        &"a".repeat(64),
    ] {
        assert_eq!(IssuerName::parse(bad), Err(ConfigError::Issuer), "{bad:?}");
    }
    let name = IssuerName::parse("okta-prod").unwrap();
    assert_eq!(name.to_string(), "okta-prod");
    assert_eq!(format!("{name:?}"), "IssuerName(okta-prod)");
}

#[test]
fn the_audience_and_the_skew_are_checked() {
    for bad in ["", "has space", "tab\there", &"a".repeat(513), "ünïcode"] {
        assert_eq!(
            ReceiverConfig::new(bad, vec![okta_spec()]).unwrap_err(),
            ConfigError::Audience,
            "{bad:?}"
        );
    }
    assert!(ReceiverConfig::new(&"a".repeat(512), vec![okta_spec()]).is_ok());
    assert!(ReceiverConfig::with_future_skew(AUDIENCE, vec![okta_spec()], MAX_FUTURE_SKEW).is_ok());
    assert_eq!(
        ReceiverConfig::with_future_skew(
            AUDIENCE,
            vec![okta_spec()],
            MAX_FUTURE_SKEW + Duration::from_millis(1)
        )
        .unwrap_err(),
        ConfigError::FutureSkew
    );
    let config =
        ReceiverConfig::with_future_skew(AUDIENCE, vec![okta_spec()], Duration::ZERO).unwrap();
    assert_eq!(config.future_skew(), Duration::ZERO);
}

#[test]
fn the_number_of_issuers_is_bounded_and_each_is_unique() {
    assert_eq!(refused(vec![]), ConfigError::IssuerCount);
    let many: Vec<IssuerSpec> = (0..=MAX_ISSUERS)
        .map(|i| {
            let mut spec = okta_spec();
            spec.issuer = format!("https://issuer-{i}.example");
            spec.name = IssuerName::parse(&format!("issuer-{i}")).unwrap();
            spec
        })
        .collect();
    assert_eq!(refused(many.clone()), ConfigError::IssuerCount);
    assert!(ReceiverConfig::new(AUDIENCE, many[..MAX_ISSUERS].to_vec()).is_ok());

    let mut same_iss = okta_spec();
    same_iss.name = IssuerName::parse("other-name").unwrap();
    assert_eq!(
        refused(vec![okta_spec(), same_iss]),
        ConfigError::DuplicateIssuer
    );
    let mut same_name = entra_spec();
    same_name.name = IssuerName::parse("okta-prod").unwrap();
    assert_eq!(
        refused(vec![okta_spec(), same_name]),
        ConfigError::DuplicateIssuer
    );

    let mut bad_iss = okta_spec();
    bad_iss.issuer = "https://acme okta.example".to_owned();
    assert_eq!(refused(vec![bad_iss]), ConfigError::Issuer);
}

#[test]
fn keys_are_bounded_unique_and_named_when_there_are_several() {
    let mut none = okta_spec();
    none.keys.clear();
    assert_eq!(refused(vec![none]), ConfigError::KeyCount);

    let mut nine = okta_spec();
    nine.keys = (0..9)
        .map(|i| PinnedKey {
            kid: Some(format!("k{i}")),
            key: IssuerKey::es256(
                SigningKey::generate(SignatureAlgorithm::Es256)
                    .unwrap()
                    .public_key(),
            )
            .unwrap(),
        })
        .collect();
    assert_eq!(refused(vec![nine.clone()]), ConfigError::KeyCount);
    nine.keys.truncate(8);
    assert!(ReceiverConfig::new(AUDIENCE, vec![nine]).is_ok());

    let mut unnamed = okta_spec();
    unnamed.keys[1].kid = None;
    assert_eq!(refused(vec![unnamed]), ConfigError::KidRequired);

    let mut same_kid = okta_spec();
    same_kid.keys[1].kid = same_kid.keys[0].kid.clone();
    assert_eq!(refused(vec![same_kid]), ConfigError::DuplicateKey);

    let mut same_key = okta_spec();
    same_key.keys[1].key = same_key.keys[0].key.clone();
    assert_eq!(refused(vec![same_key]), ConfigError::DuplicateKey);
}

#[test]
fn only_rs256_and_es256_keys_can_be_pinned() {
    let ed25519 = SigningKey::generate(SignatureAlgorithm::Ed25519)
        .unwrap()
        .public_key();
    assert_eq!(IssuerKey::es256(ed25519), Err(ConfigError::KeyAlgorithm));
    let es256 = keys().okta_current.pinned().key;
    assert_eq!(es256.algorithm(), "ES256");
    let rs256 = keys().entra.pinned().key;
    assert_eq!(rs256.algorithm(), "RS256");
    assert_ne!(es256.thumbprint(), rs256.thumbprint());
    assert_eq!(rs256.thumbprint().as_str().len(), 43);
}

#[test]
fn subject_issuers_and_event_types_are_bounded_and_printable() {
    let mut none = okta_spec();
    none.subject_issuers.clear();
    assert_eq!(refused(vec![none]), ConfigError::SubjectIssuers);
    let mut nine = okta_spec();
    nine.subject_issuers = (0..9).map(|i| format!("https://idp-{i}.example")).collect();
    assert_eq!(refused(vec![nine]), ConfigError::SubjectIssuers);
    let mut eight = okta_spec();
    eight.subject_issuers = (0..8).map(|i| format!("https://idp-{i}.example")).collect();
    assert!(ReceiverConfig::new(AUDIENCE, vec![eight]).is_ok());
    let mut spaced = okta_spec();
    spaced.subject_issuers = vec!["https://idp .example".to_owned()];
    assert_eq!(refused(vec![spaced]), ConfigError::SubjectIssuers);

    let mut no_events = okta_spec();
    no_events.events.clear();
    assert_eq!(refused(vec![no_events]), ConfigError::EventTypes);
    let mut seventeen = okta_spec();
    seventeen.events = (0..17)
        .map(|i| (format!("urn:example:event:{i}"), Cause::UserDisabled))
        .collect();
    assert_eq!(refused(vec![seventeen.clone()]), ConfigError::EventTypes);
    seventeen.events.truncate(16);
    assert!(ReceiverConfig::new(AUDIENCE, vec![seventeen]).is_ok());
    let mut twice = okta_spec();
    twice
        .events
        .push((CAEP_SESSION_REVOKED.to_owned(), Cause::UserDeleted));
    assert_eq!(refused(vec![twice]), ConfigError::EventTypes);
    let mut long = okta_spec();
    long.events = vec![("u".repeat(257), Cause::UserDisabled)];
    assert_eq!(refused(vec![long]), ConfigError::EventTypes);
}

#[test]
fn the_window_is_between_a_minute_and_a_day() {
    for (age, ok) in [
        (MIN_MAX_AGE, true),
        (MAX_MAX_AGE, true),
        (MIN_MAX_AGE - Duration::from_millis(1), false),
        (MAX_MAX_AGE + Duration::from_millis(1), false),
    ] {
        let mut spec = okta_spec();
        spec.max_age = Some(age);
        assert_eq!(
            ReceiverConfig::new(AUDIENCE, vec![spec]).is_ok(),
            ok,
            "{age:?}"
        );
    }
    let mut spec = okta_spec();
    spec.max_age = Some(Duration::ZERO);
    assert_eq!(refused(vec![spec]), ConfigError::MaxAge);
}

#[test]
fn every_cause_has_its_own_reason_code() {
    assert_eq!(Cause::SessionRevoked.reason_code(), "idp_session_revoked");
    assert_eq!(Cause::UserDisabled.reason_code(), "idp_user_disabled");
    assert_eq!(Cause::UserDeleted.reason_code(), "idp_user_deleted");
}

#[test]
fn an_ed25519_key_placed_in_the_es256_variant_is_refused_at_load() {
    // Review finding R1: the variant is public, so a loader can put any
    // PublicKey in it; the check at load is what keeps EdDSA tokens out.
    let ed25519 = SigningKey::generate(SignatureAlgorithm::Ed25519)
        .unwrap()
        .public_key();
    let mut spec = okta_spec();
    spec.keys = vec![PinnedKey {
        kid: None,
        key: IssuerKey::Es256(ed25519),
    }];
    assert_eq!(refused(vec![spec]), ConfigError::KeyAlgorithm);
}

#[test]
fn a_kid_is_any_short_printable_text_including_standard_base64() {
    // Review finding R8: identifiers in standard base64 can be pinned.
    for kid in ["wU3ifIIaLOUAReRB/FG6eM1P1QM=", "abc+def", &"k".repeat(256)] {
        let mut spec = okta_spec();
        spec.keys[0].kid = Some(kid.to_owned());
        assert!(ReceiverConfig::new(AUDIENCE, vec![spec]).is_ok(), "{kid}");
    }
    for kid in ["", "has space", "tab\t", &"k".repeat(257), "ünï"] {
        let mut spec = okta_spec();
        spec.keys[0].kid = Some(kid.to_owned());
        assert_eq!(refused(vec![spec]), ConfigError::Kid, "{kid:?}");
    }
}

#[test]
fn the_write_budget_is_bounded() {
    for (budget, ok) in [(1, true), (100_000, true), (0, false), (100_001, false)] {
        let mut spec = okta_spec();
        spec.writes_per_minute = Some(budget);
        assert_eq!(
            ReceiverConfig::new(AUDIENCE, vec![spec]).is_ok(),
            ok,
            "{budget}"
        );
    }
    let mut spec = okta_spec();
    spec.writes_per_minute = Some(0);
    assert_eq!(refused(vec![spec]), ConfigError::WriteBudget);
}
