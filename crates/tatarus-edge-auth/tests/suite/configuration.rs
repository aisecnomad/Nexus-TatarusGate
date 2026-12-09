//! What configuration may say, checked when it loads.

use std::time::Duration;

use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_edge_auth::{
    ConfigError, DEFAULT_EXP_LEEWAY, DEFAULT_LEEWAY, DEFAULT_MAX_TOKEN_LIFETIME,
    DEFAULT_SESSION_HOLD, EdgeConfig, IssuerKey, MAX_EXP_LEEWAY, MAX_ISSUERS, MAX_LEEWAY,
    MAX_MAX_AUTH_AGE, MAX_MAX_TOKEN_LIFETIME, MAX_SESSION_HOLD, MIN_MAX_TOKEN_LIFETIME,
    MIN_SESSION_HOLD, PinnedKey, Route,
};

use crate::common::*;

fn refused(edit: impl FnOnce(&mut tatarus_edge_auth::EdgeSpec)) -> ConfigError {
    let mut spec = spec();
    edit(&mut spec);
    EdgeConfig::new(spec).unwrap_err()
}

/// The two leeways are one clock rule (CR-18): the configuration holds a
/// `FreshnessPolicy` built from the spec, whose caps are this crate's caps,
/// and each of its two refusals is this crate's matching `ConfigError`, in
/// the order the edge always checked them.
#[test]
fn the_leeways_are_one_freshness_policy_with_the_crate_caps() {
    use tatarus_core::freshness::FreshnessPolicy;

    assert_eq!(MAX_LEEWAY, FreshnessPolicy::MAX_SKEW_AHEAD);
    assert_eq!(MAX_EXP_LEEWAY, FreshnessPolicy::MAX_EXPIRY_LEEWAY);
    assert_eq!(DEFAULT_EXP_LEEWAY, FreshnessPolicy::DEFAULT_EXPIRY_LEEWAY);
    let config = config();
    assert_eq!(
        config.freshness(),
        &FreshnessPolicy::new(DEFAULT_LEEWAY, DEFAULT_EXP_LEEWAY).unwrap()
    );
    assert_eq!(config.freshness().max_skew_ahead(), config.leeway());
    assert_eq!(config.freshness().expiry_leeway(), config.exp_leeway());

    let mut both = spec();
    both.leeway = Some(Duration::from_secs(2));
    both.exp_leeway = Some(Duration::from_secs(3));
    let config = EdgeConfig::new(both).unwrap();
    assert_eq!(
        config.freshness(),
        &FreshnessPolicy::new(Duration::from_secs(2), Duration::from_secs(3)).unwrap()
    );
    // At the caps the policy builds; a millisecond over each is its own refusal.
    let mut at_caps = spec();
    at_caps.leeway = Some(MAX_LEEWAY);
    at_caps.exp_leeway = Some(MAX_EXP_LEEWAY);
    assert!(EdgeConfig::new(at_caps).is_ok());
    assert_eq!(
        refused(|spec| spec.leeway = Some(MAX_LEEWAY + Duration::from_millis(1))),
        ConfigError::Leeway
    );
    assert_eq!(
        refused(|spec| spec.exp_leeway = Some(MAX_EXP_LEEWAY + Duration::from_millis(1))),
        ConfigError::ExpLeeway
    );
    // Both over: the skew is refused first, as before.
    assert_eq!(
        refused(|spec| {
            spec.leeway = Some(MAX_LEEWAY + Duration::from_millis(1));
            spec.exp_leeway = Some(MAX_EXP_LEEWAY + Duration::from_millis(1));
        }),
        ConfigError::Leeway
    );
}

#[test]
fn the_defaults_apply_when_nothing_is_said() {
    let config = config();
    assert_eq!(config.resource().as_str(), RESOURCE);
    assert_eq!(config.leeway(), DEFAULT_LEEWAY);
    assert_eq!(config.exp_leeway(), DEFAULT_EXP_LEEWAY);
    assert_eq!(config.exp_leeway(), Duration::ZERO);
    assert_eq!(config.session_hold(), DEFAULT_SESSION_HOLD);
    assert_eq!(config.issuers().len(), 2);
    assert_eq!(
        config.issuer(OKTA).unwrap().max_token_lifetime(),
        DEFAULT_MAX_TOKEN_LIFETIME
    );
    assert_eq!(
        config.issuer(OKTA).unwrap().max_token_lifetime(),
        Duration::from_secs(3600)
    );
    assert_eq!(
        config.issuer(KEYCLOAK).unwrap().max_token_lifetime(),
        Duration::from_secs(3600)
    );
    assert!(config.issuer("https://other.example").is_none());
    assert!(format!("{:?}", config.issuer(OKTA).unwrap()).contains("keys: 2"));
}

#[test]
fn the_resource_is_an_https_uri_in_normal_form() {
    for resource in [
        "",
        "http://gate.example/mcp",
        "https://GATE.example/mcp",
        "https://gate.example:443/mcp",
        "https://gate.example/mcp?x=1",
        "https://gate.example/mcp#f",
        "https://gate.example/./mcp",
        "https://gate.example/%6Dcp",
        "https://user@gate.example/mcp",
        "gate.example/mcp",
    ] {
        assert_eq!(
            refused(|spec| spec.resource = resource.to_owned()),
            ConfigError::Resource,
            "{resource}"
        );
    }
    for resource in [
        "https://gate.example/",
        "https://gate.example",
        "https://gate.example:8443",
        "https://gate.example:8443/mcp/x",
    ] {
        let mut spec = spec();
        spec.resource = resource.to_owned();
        assert!(EdgeConfig::new(spec).is_ok(), "{resource}");
    }
}

#[test]
fn issuers_are_bounded_distinct_and_printable() {
    assert_eq!(
        refused(|spec| spec.issuers.clear()),
        ConfigError::IssuerCount
    );
    assert_eq!(
        refused(|spec| {
            spec.issuers = (0..=MAX_ISSUERS)
                .map(|n| {
                    let mut issuer = keycloak_spec();
                    issuer.issuer = format!("https://idp{n}.example");
                    issuer
                })
                .collect();
        }),
        ConfigError::IssuerCount
    );
    assert_eq!(
        refused(|spec| spec.issuers.push(okta_spec())),
        ConfigError::DuplicateIssuer
    );
    for issuer in ["", "https://idp.example/a b", "https://idp.example/\u{e9}"] {
        assert_eq!(
            refused(|spec| spec.issuers[1].issuer = issuer.to_owned()),
            ConfigError::Issuer,
            "{issuer}"
        );
    }
    assert_eq!(
        refused(|spec| spec.issuers[1].issuer = format!("https://{}", "a".repeat(505))),
        ConfigError::Issuer
    );
}

#[test]
fn keys_are_bounded_named_distinct_and_rs256_or_es256() {
    assert_eq!(
        refused(|spec| spec.issuers[0].keys.clear()),
        ConfigError::KeyCount
    );
    assert_eq!(
        refused(|spec| {
            let key = &keys().keycloak;
            spec.issuers[0].keys = (0..9)
                .map(|n| PinnedKey {
                    kid: Some(format!("k{n}")),
                    key: if n == 0 {
                        key.pinned().key
                    } else {
                        IssuerKey::es256(
                            SigningKey::generate(SignatureAlgorithm::Es256)
                                .unwrap()
                                .public_key(),
                        )
                        .unwrap()
                    },
                })
                .collect();
        }),
        ConfigError::KeyCount
    );
    assert_eq!(
        refused(|spec| spec.issuers[0].keys[1].kid = None),
        ConfigError::KidRequired
    );
    for kid in ["", "a b", "\u{e9}"] {
        assert_eq!(
            refused(|spec| spec.issuers[0].keys[1].kid = Some(kid.to_owned())),
            ConfigError::Kid,
            "{kid:?}"
        );
    }
    assert_eq!(
        refused(|spec| spec.issuers[0].keys[1].kid = Some("x".repeat(257))),
        ConfigError::Kid
    );
    assert_eq!(
        refused(|spec| spec.issuers[0].keys[1].kid = Some("okta-1".to_owned())),
        ConfigError::DuplicateKey
    );
    assert_eq!(
        refused(|spec| spec.issuers[0].keys[1].key = spec.issuers[0].keys[0].key.clone()),
        ConfigError::DuplicateKey
    );
    let ed25519 = SigningKey::generate(SignatureAlgorithm::Ed25519)
        .unwrap()
        .public_key();
    assert_eq!(
        refused(|spec| spec.issuers[1].keys[0].key = IssuerKey::Es256(ed25519)),
        ConfigError::KeyAlgorithm
    );
}

#[test]
fn times_are_bounded() {
    for lifetime in [
        MIN_MAX_TOKEN_LIFETIME - Duration::from_secs(1),
        MAX_MAX_TOKEN_LIFETIME + Duration::from_secs(1),
    ] {
        assert_eq!(
            refused(|spec| spec.issuers[0].max_token_lifetime = Some(lifetime)),
            ConfigError::MaxTokenLifetime
        );
    }
    // A day is reachable, and only by writing it for an issuer.
    assert_eq!(MAX_MAX_TOKEN_LIFETIME, Duration::from_secs(24 * 60 * 60));
    for lifetime in [MIN_MAX_TOKEN_LIFETIME, MAX_MAX_TOKEN_LIFETIME] {
        let mut spec = spec();
        spec.issuers[0].max_token_lifetime = Some(lifetime);
        let config = EdgeConfig::new(spec).unwrap();
        assert_eq!(config.issuer(OKTA).unwrap().max_token_lifetime(), lifetime);
    }
    assert_eq!(
        refused(|spec| spec.leeway = Some(MAX_LEEWAY + Duration::from_millis(1))),
        ConfigError::Leeway
    );
    let mut zero = spec();
    zero.leeway = Some(Duration::ZERO);
    assert!(EdgeConfig::new(zero).is_ok());
    assert_eq!(
        refused(|spec| spec.exp_leeway = Some(MAX_EXP_LEEWAY + Duration::from_millis(1))),
        ConfigError::ExpLeeway
    );
    for exp_leeway in [Duration::ZERO, MAX_EXP_LEEWAY] {
        let mut spec = spec();
        spec.exp_leeway = Some(exp_leeway);
        assert_eq!(EdgeConfig::new(spec).unwrap().exp_leeway(), exp_leeway);
    }
    for hold in [
        MIN_SESSION_HOLD - Duration::from_secs(1),
        MAX_SESSION_HOLD + Duration::from_secs(1),
    ] {
        assert_eq!(
            refused(|spec| spec.session_hold = Some(hold)),
            ConfigError::SessionHold
        );
    }
}

#[test]
fn routes_are_https_endpoints_with_bounded_demands() {
    let route = Route::new(TOOLS).unwrap();
    assert_eq!(route.endpoint().as_str(), TOOLS);
    assert!(!route.requires_dpop());
    assert_eq!(route.max_auth_age(), None);
    assert!(route.clone().requiring_dpop().requires_dpop());
    // A route's endpoint is read in normal form.
    assert_eq!(
        Route::new("https://GATE.example:443/mcp/./tools")
            .unwrap()
            .endpoint()
            .as_str(),
        TOOLS
    );
    for endpoint in ["http://gate.example/mcp", "https://gate.example/mcp?x", ""] {
        assert_eq!(Route::new(endpoint).unwrap_err(), ConfigError::Endpoint);
    }
    for age in [
        Duration::ZERO,
        Duration::from_millis(1500),
        MAX_MAX_AUTH_AGE + Duration::from_secs(1),
    ] {
        assert_eq!(
            route.clone().with_max_auth_age(age).unwrap_err(),
            ConfigError::MaxAuthAge,
            "{age:?}"
        );
    }
    assert_eq!(
        route
            .with_max_auth_age(MAX_MAX_AUTH_AGE)
            .unwrap()
            .max_auth_age(),
        Some(MAX_MAX_AUTH_AGE)
    );
}
