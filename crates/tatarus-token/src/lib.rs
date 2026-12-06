//! Delegation tokens for Nexus TatarusGate: mint, exchange and verify.
//!
//! A delegation token is a JWS compact serialisation (RFC 7515) carrying claims
//! that say who started a delegation tree, which single resource the token is for,
//! how many agentic hops remain, and which key the presenter must hold. The Token
//! Service mints root tokens and exchanges parent tokens for narrower child tokens
//! (RFC 8693). Every enforcement point verifies the token before anything else.
//!
//! # Design rules
//!
//! * **No I/O.** Time comes from [`tatarus_core::Clock`], keys come from callers,
//!   random bytes come from [`tatarus_crypto::random`]. Nothing here reads a
//!   socket, a file or an environment variable.
//! * **Parse, don't validate.** A [`DelegationClaims`] value exists only when
//!   every field has been checked. The fields are private, and the only paths that
//!   produce one are [`TokenMint`], [`TokenExchange`] and [`TokenVerifier`].
//! * **Authority only narrows.** A child token cannot outlive its parent, cannot
//!   address a resource the parent does not authorise, and an agentic exchange
//!   spends a hop.
//! * **Canonical JSON everywhere.** Claims are serialised with
//!   [`tatarus_canon::canonical_bytes_of`] so that two serialisations of the same
//!   value give the same bytes and the same signature.

mod claims;
mod error;
mod exchange;
mod mint;
mod record;
mod verify;

pub use claims::DelegationClaims;
pub use error::TokenError;
pub use exchange::{ExchangedToken, TokenExchange};
pub use mint::{MintedToken, TokenMint};
pub use record::{ExchangeRecord, MintRecord, TxnEvent};
pub use verify::{TokenVerifier, VerifiedToken};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tatarus_core::{
        KeyId, ManualClock, ResourceUri, StateIsolation, Subject,
        UnixMillis, UserHandle,
    };
    use tatarus_crypto::{SignatureAlgorithm, SigningKey};

    use crate::{TokenExchange, TokenMint, TokenVerifier};

    const ISSUER: &str = "tatarus-test";

    fn clock_at(epoch_secs: i64) -> ManualClock {
        ManualClock::new(UnixMillis::from_secs(epoch_secs))
    }

    fn test_subject() -> Subject {
        Subject::User(UserHandle::from_bytes([0x01; 8]))
    }

    fn test_resource() -> ResourceUri {
        ResourceUri::parse("https://api.example.com/v1").unwrap()
    }

    fn test_key_id() -> KeyId {
        KeyId::parse("presenter-key-thumbprint-01").unwrap()
    }

    fn child_key_id() -> KeyId {
        KeyId::parse("child-key-thumbprint-02").unwrap()
    }

    // ── mint ────────────────────────────────────────────────────────

    #[test]
    fn mint_root_produces_a_valid_token() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let result = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        assert!(!result.compact().is_empty());
        assert_eq!(result.claims().iss(), ISSUER);
        assert_eq!(*result.claims().sub(), test_subject());
        assert_eq!(*result.claims().aud(), test_resource());
        assert_eq!(result.claims().hop_remaining(), 3);
        assert_eq!(result.claims().state_isolation(), StateIsolation::PerRequest);
        assert_eq!(result.claims().lifetime_secs(), 60);
        assert_eq!(result.record().hop_remaining, 3);
    }

    #[test]
    fn mint_root_uses_full_hop_budget() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let a = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        assert_eq!(a.claims().hop_remaining(), 3);
    }

    #[test]
    fn mint_renewal_reuses_txn() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let root = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let original_txn = root.claims().txn().clone();

        let renewal = mint
            .mint_renewal(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
                original_txn.clone(),
                2,
            )
            .unwrap();

        assert_eq!(*renewal.claims().txn(), original_txn);
    }

    #[test]
    fn mint_renewal_rejects_hops_over_ceiling() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);
        let mint = TokenMint::new(ISSUER, &key, &clock);

        let root = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let err = mint
            .mint_renewal(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
                root.claims().txn().clone(),
                4,
            )
            .unwrap_err();

        assert!(
            format!("{err}").contains("HOPS_CEILING"),
            "expected hop ceiling error, got: {err}"
        );
    }

    #[test]
    fn two_mints_produce_different_tokens() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let a = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();
        let b = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        assert_ne!(a.claims().jti(), b.claims().jti());
        assert_ne!(a.claims().txn(), b.claims().txn());
    }

    // ── verify ──────────────────────────────────────────────────────

    #[test]
    fn mint_then_verify_round_trips() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let verified = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap();

        assert_eq!(verified.claims().iss(), ISSUER);
        assert_eq!(verified.claims().hop_remaining(), 3);
    }

    #[test]
    fn verify_rejects_expired_token() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        clock.advance(Duration::from_secs(70));

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let err = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap_err();

        assert!(
            format!("{err}").contains("expired"),
            "expected expiry error, got: {err}"
        );
    }

    #[test]
    fn verify_rejects_wrong_issuer() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let verifier = TokenVerifier::new("wrong-issuer", &clock);
        let err = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap_err();

        assert!(
            format!("{err}").contains("issuer"),
            "expected issuer error, got: {err}"
        );
    }

    #[test]
    fn verify_rejects_wrong_audience() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let wrong_resource =
            ResourceUri::parse("https://other.example.com/v2").unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let err = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &wrong_resource,
                &test_key_id(),
            )
            .unwrap_err();

        assert!(
            format!("{err}").contains("audience"),
            "expected audience error, got: {err}"
        );
    }

    #[test]
    fn verify_rejects_wrong_presenter_key() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let wrong_key = KeyId::parse("wrong-presenter-key").unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let err = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &wrong_key,
            )
            .unwrap_err();

        assert!(
            format!("{err}").contains("confirmation"),
            "expected cnf error, got: {err}"
        );
    }

    #[test]
    fn verify_rejects_wrong_signing_key() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let other_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let err = verifier
            .verify(
                minted.compact(),
                &other_key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap_err();

        assert!(
            format!("{err}").contains("signature") || format!("{err}").contains("JWS"),
            "expected signature error, got: {err}"
        );
    }

    #[test]
    fn verify_rejects_future_token() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let future_clock = clock_at(1_700_001_000);

        let mint = TokenMint::new(ISSUER, &key, &future_clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let past_clock = clock_at(1_700_000_000);
        let verifier = TokenVerifier::new(ISSUER, &past_clock);
        let err = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap_err();

        assert!(
            format!("{err}").contains("not yet valid"),
            "expected not-yet-valid error, got: {err}"
        );
    }

    // ── exchange ────────────────────────────────────────────────────

    #[test]
    fn agentic_exchange_decrements_hop() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let parent = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap();

        let exchange = TokenExchange::new(ISSUER, &key, &clock);
        let exchanged = exchange
            .exchange(
                &parent,
                test_subject(),
                &test_resource(),
                child_key_id(),
                true,
                StateIsolation::PerRequest,
            )
            .unwrap();

        assert_eq!(exchanged.claims().hop_remaining(), 2);
        assert_eq!(*exchanged.claims().cnf_jkt(), child_key_id());
        assert_eq!(*exchanged.claims().aud(), test_resource());
        assert!(exchanged.claims().lifetime_secs() <= 60);
        assert_eq!(exchanged.record().child_hop_remaining, 2);
        assert!(exchanged.record().agentic);
    }

    #[test]
    fn non_agentic_exchange_preserves_hop() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let parent = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap();

        let exchange = TokenExchange::new(ISSUER, &key, &clock);
        let exchanged = exchange
            .exchange(
                &parent,
                test_subject(),
                &test_resource(),
                child_key_id(),
                false,
                StateIsolation::PerRequest,
            )
            .unwrap();

        assert_eq!(exchanged.claims().hop_remaining(), 3);
        assert!(!exchanged.record().agentic);
    }

    #[test]
    fn exchange_sets_act_claim() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        assert!(minted.claims().act_sub().is_none());

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let parent = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap();

        let requester = Subject::User(UserHandle::from_bytes([0x02; 8]));
        let exchange = TokenExchange::new(ISSUER, &key, &clock);
        let exchanged = exchange
            .exchange(
                &parent,
                requester.clone(),
                &test_resource(),
                child_key_id(),
                true,
                StateIsolation::PerRequest,
            )
            .unwrap();

        assert_eq!(
            *exchanged.claims().act_sub().unwrap(),
            requester,
        );
    }

    #[test]
    fn exchanged_token_can_be_verified() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let parent = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap();

        let exchange = TokenExchange::new(ISSUER, &key, &clock);
        let exchanged = exchange
            .exchange(
                &parent,
                test_subject(),
                &test_resource(),
                child_key_id(),
                true,
                StateIsolation::PerRequest,
            )
            .unwrap();

        let child_verified = verifier
            .verify(
                exchanged.compact(),
                &key.public_key(),
                &test_resource(),
                &child_key_id(),
            )
            .unwrap();

        assert_eq!(child_verified.claims().hop_remaining(), 2);
        assert_eq!(*child_verified.claims().cnf_jkt(), child_key_id());
    }

    #[test]
    fn zero_hops_refuses_agentic_exchange() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let root = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let exchange = TokenExchange::new(ISSUER, &key, &clock);

        let mut current_compact = root.into_compact();
        let mut current_key = test_key_id();

        for i in 0..3u8 {
            let v = verifier
                .verify(
                    &current_compact,
                    &key.public_key(),
                    &test_resource(),
                    &current_key,
                )
                .unwrap();
            let new_key =
                KeyId::parse(&format!("hop-{}-key", i + 1)).unwrap();
            let ex = exchange
                .exchange(
                    &v,
                    test_subject(),
                    &test_resource(),
                    new_key.clone(),
                    true,
                    StateIsolation::PerRequest,
                )
                .unwrap();
            current_compact = ex.into_compact();
            current_key = new_key;
        }

        let final_v = verifier
            .verify(
                &current_compact,
                &key.public_key(),
                &test_resource(),
                &current_key,
            )
            .unwrap();

        assert_eq!(final_v.claims().hop_remaining(), 0);

        let err = exchange
            .exchange(
                &final_v,
                test_subject(),
                &test_resource(),
                KeyId::parse("too-far").unwrap(),
                true,
                StateIsolation::PerRequest,
            )
            .unwrap_err();

        assert!(
            format!("{err}").contains("hop"),
            "agentic exchange at zero hops should fail, got: {err}"
        );
    }

    #[test]
    fn zero_hops_allows_non_agentic_exchange() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let root = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let exchange = TokenExchange::new(ISSUER, &key, &clock);

        let mut current_compact = root.into_compact();
        let mut current_key = test_key_id();

        for i in 0..3u8 {
            let v = verifier
                .verify(
                    &current_compact,
                    &key.public_key(),
                    &test_resource(),
                    &current_key,
                )
                .unwrap();
            let new_key =
                KeyId::parse(&format!("hop-{}-key", i + 1)).unwrap();
            let ex = exchange
                .exchange(
                    &v,
                    test_subject(),
                    &test_resource(),
                    new_key.clone(),
                    true,
                    StateIsolation::PerRequest,
                )
                .unwrap();
            current_compact = ex.into_compact();
            current_key = new_key;
        }

        let final_v = verifier
            .verify(
                &current_compact,
                &key.public_key(),
                &test_resource(),
                &current_key,
            )
            .unwrap();

        assert_eq!(final_v.claims().hop_remaining(), 0);

        let result = exchange
            .exchange(
                &final_v,
                test_subject(),
                &test_resource(),
                KeyId::parse("non-agentic-key").unwrap(),
                false,
                StateIsolation::PerRequest,
            )
            .unwrap();

        assert_eq!(result.claims().hop_remaining(), 0);
    }

    #[test]
    fn exchange_rejects_audience_mismatch() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let parent = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap();

        let wrong_aud =
            ResourceUri::parse("https://other.example.com/v2").unwrap();
        let exchange = TokenExchange::new(ISSUER, &key, &clock);
        let err = exchange
            .exchange(
                &parent,
                test_subject(),
                &wrong_aud,
                child_key_id(),
                true,
                StateIsolation::PerRequest,
            )
            .unwrap_err();

        assert!(
            format!("{err}").contains("audience"),
            "expected audience error, got: {err}"
        );
    }

    #[test]
    fn exchange_narrows_expiry() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        clock.advance(Duration::from_secs(30));

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let parent = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap();

        let exchange = TokenExchange::new(ISSUER, &key, &clock);
        let exchanged = exchange
            .exchange(
                &parent,
                test_subject(),
                &test_resource(),
                child_key_id(),
                true,
                StateIsolation::PerRequest,
            )
            .unwrap();

        assert!(
            exchanged.claims().lifetime_secs() <= 30,
            "child lifetime {} should be capped at parent's remaining ~30s",
            exchanged.claims().lifetime_secs()
        );
    }

    #[test]
    fn exchange_rejects_expired_parent() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let parent = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap();

        clock.advance(Duration::from_secs(70));

        let exchange = TokenExchange::new(ISSUER, &key, &clock);
        let err = exchange
            .exchange(
                &parent,
                test_subject(),
                &test_resource(),
                child_key_id(),
                true,
                StateIsolation::PerRequest,
            )
            .unwrap_err();

        assert!(
            format!("{err}").contains("expired"),
            "expected expired error, got: {err}"
        );
    }

    // ── three-hop chain ─────────────────────────────────────────────

    #[test]
    fn three_hop_agentic_chain_works_and_fourth_is_refused() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let root = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let exchange = TokenExchange::new(ISSUER, &key, &clock);

        let mut current_compact = root.into_compact();
        let mut current_presenter = test_key_id();

        for hop in 0..3u8 {
            let verified = verifier
                .verify(
                    &current_compact,
                    &key.public_key(),
                    &test_resource(),
                    &current_presenter,
                )
                .unwrap();

            let new_presenter =
                KeyId::parse(&format!("hop-{}-key", hop + 1)).unwrap();

            let exchanged = exchange
                .exchange(
                    &verified,
                    test_subject(),
                    &test_resource(),
                    new_presenter.clone(),
                    true,
                    StateIsolation::PerRequest,
                )
                .unwrap();

            assert_eq!(exchanged.claims().hop_remaining(), 2 - hop);
            current_compact = exchanged.into_compact();
            current_presenter = new_presenter;
        }

        let final_verified = verifier
            .verify(
                &current_compact,
                &key.public_key(),
                &test_resource(),
                &current_presenter,
            )
            .unwrap();

        assert_eq!(final_verified.claims().hop_remaining(), 0);

        let err = exchange
            .exchange(
                &final_verified,
                test_subject(),
                &test_resource(),
                KeyId::parse("too-far").unwrap(),
                true,
                StateIsolation::PerRequest,
            )
            .unwrap_err();

        assert!(
            format!("{err}").contains("hop"),
            "fourth agentic exchange should fail, got: {err}"
        );
    }

    // ── claims invariants ───────────────────────────────────────────

    #[test]
    fn child_inherits_txn_and_issuer_from_parent() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let parent = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap();

        let exchange = TokenExchange::new(ISSUER, &key, &clock);
        let exchanged = exchange
            .exchange(
                &parent,
                test_subject(),
                &test_resource(),
                child_key_id(),
                true,
                StateIsolation::PerRequest,
            )
            .unwrap();

        assert_eq!(exchanged.claims().txn(), parent.claims().txn());
        assert_eq!(exchanged.claims().iss(), parent.claims().iss());
        assert_eq!(exchanged.claims().sub(), parent.claims().sub());
        assert_ne!(exchanged.claims().jti(), parent.claims().jti());
    }

    #[test]
    fn mint_with_es256_also_round_trips() {
        let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::SingleUser,
            )
            .unwrap();

        let verifier = TokenVerifier::new(ISSUER, &clock);
        let verified = verifier
            .verify(
                minted.compact(),
                &key.public_key(),
                &test_resource(),
                &test_key_id(),
            )
            .unwrap();

        assert_eq!(
            verified.claims().state_isolation(),
            StateIsolation::SingleUser,
        );
    }

    #[test]
    fn claims_is_expired_respects_millisecond_clock() {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = clock_at(1_700_000_000);

        let mint = TokenMint::new(ISSUER, &key, &clock);
        let minted = mint
            .mint_root(
                test_subject(),
                test_resource(),
                test_key_id(),
                StateIsolation::PerRequest,
            )
            .unwrap();

        let claims_exp_secs = minted.claims().exp();

        let just_before = UnixMillis(claims_exp_secs * 1000 - 1);
        assert!(!minted.claims().is_expired(&just_before));

        let at_expiry = UnixMillis(claims_exp_secs * 1000);
        assert!(minted.claims().is_expired(&at_expiry));
    }
}
