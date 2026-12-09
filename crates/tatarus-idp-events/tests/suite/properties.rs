//! Properties over many inputs: nothing but a valid token is accepted, and
//! the decision on the window and the audience matches a plain statement of
//! the rule.

use proptest::prelude::*;
use serde_json::json;
use tatarus_idp_events::event_types::{CAEP_SESSION_REVOKED, RISC_ACCOUNT_PURGED, SCIM_DEACTIVATE};
use tatarus_idp_events::{Delivery, Rejection};

use crate::common::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Any bytes at all: no panic, no acceptance, no write.
    #[test]
    fn arbitrary_bytes_are_never_accepted(body in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let h = Harness::new();
        let delivery = h.receiver.receive(&body, now());
        prop_assert!(matches!(delivery, Delivery::Rejected(_)));
        prop_assert!(h.sink.writes().is_empty());
    }

    /// Three dot-separated segments of arbitrary base64url text: the shape
    /// of a token, with nothing behind it.
    #[test]
    fn token_shaped_noise_is_never_accepted(
        a in "[A-Za-z0-9_-]{1,64}",
        b in "[A-Za-z0-9_-]{1,64}",
        c in "[A-Za-z0-9_-]{1,96}",
    ) {
        let h = Harness::new();
        let delivery = h.receive(&format!("{a}.{b}.{c}"));
        prop_assert!(matches!(delivery, Delivery::Rejected(_)));
        prop_assert!(h.sink.writes().is_empty());
    }

    /// The decision on `iat` and `aud` is the rule written plainly: accepted
    /// exactly when the token is addressed here and issued inside issuer B's
    /// ten-minute window, at most thirty seconds ahead (the outside-party
    /// skew, CR-18).
    #[test]
    fn the_window_and_the_audience_decide_as_the_rule_says(
        offset in -1200_i64..1200,
        addressed in any::<bool>(),
        extra_audiences in 0_usize..3,
    ) {
        let h = Harness::new();
        let mut c = claims(ENTRA, CAEP_SESSION_REVOKED, iss_sub(ENTRA, "u-prop"), "e-prop");
        c["iat"] = json!(NOW_SECS + offset);
        let mut audiences: Vec<String> = (0..extra_audiences)
            .map(|i| format!("https://other-{i}.example"))
            .collect();
        if addressed {
            audiences.push(AUDIENCE.to_owned());
        }
        c["aud"] = json!(audiences);
        let delivery = h.receive(&sign(&keys().entra, &header(&keys().entra), &c));

        // Accepted inside the window; deferred when at most five minutes
        // beyond the thirty-second skew, so the transmitter retries; refused
        // beyond that, before the window, or when not addressed here.
        let skew = 30;
        let expected = if !addressed {
            Err(Err(Rejection::WrongAudience))
        } else if offset > skew + 300 {
            Err(Err(Rejection::IssuedInFuture))
        } else if offset > skew {
            Err(Ok(std::time::Duration::from_secs(u64::try_from(offset - skew).unwrap())))
        } else if offset < -600 {
            Err(Err(Rejection::Stale))
        } else {
            Ok(())
        };
        match (delivery, expected) {
            (Delivery::Accepted(_), Ok(())) => prop_assert_eq!(h.sink.writes().len(), 1),
            (Delivery::Rejected(got), Err(Err(want))) => {
                prop_assert_eq!(got, want);
                prop_assert!(h.sink.writes().is_empty());
            }
            (Delivery::Deferred(got), Err(Ok(wait))) => {
                prop_assert_eq!(got.reason, tatarus_idp_events::DeferReason::IssuedAhead);
                prop_assert_eq!(got.retry_after, wait);
                prop_assert!(h.sink.writes().is_empty());
            }
            (got, want) => prop_assert!(false, "got {:?}, expected {:?}", got, want),
        }
    }

    /// The event type decides as configuration says: issuer A may send these
    /// three and nothing else.
    #[test]
    fn only_configured_event_types_are_accepted(choice in 0_usize..6) {
        let types = [
            (CAEP_SESSION_REVOKED, true),
            (SCIM_DEACTIVATE, true),
            (tatarus_idp_events::event_types::RISC_ACCOUNT_DISABLED, true),
            (RISC_ACCOUNT_PURGED, false),
            ("https://schemas.openid.net/secevent/caep/event-type/session-established", false),
            ("urn:ietf:params:scim:event:prov:activate", false),
        ];
        let (event_type, accepted) = types[choice];
        let h = Harness::new();
        let subject = if event_type == SCIM_DEACTIVATE {
            json!({"format":"scim","uri":"/Users/directory-42"})
        } else { iss_sub(OKTA_USERS, "u") };
        let token = sign(
            &keys().okta_current,
            &header(&keys().okta_current),
            &claims(OKTA, event_type, subject, "jti-type"),
        );
        let delivery = h.receive(&token);
        if accepted {
            prop_assert!(matches!(delivery, Delivery::Accepted(_)));
        } else {
            prop_assert_eq!(delivery, Delivery::Rejected(Rejection::EventTypeNotAccepted));
        }
    }
}

/// Every single-character change of a valid token, at every position, is
/// refused and writes nothing. The substitutes are chosen to stay inside the
/// token's alphabet, so most changes still split and decode, and it is the
/// signature check or the strict decoder that must catch them.
#[test]
fn no_single_character_change_of_a_valid_token_is_accepted() {
    for token in [
        okta_session_revoked("00u-mutant", "jti-mutant"),
        entra_account_disabled("u-mutant", "e-mutant"),
    ] {
        let h = Harness::new();
        let bytes = token.as_bytes();
        let mut tried = 0_usize;
        for position in 0..bytes.len() {
            for substitute in *b"Ag_-.0" {
                if bytes[position] == substitute {
                    continue;
                }
                let mut mutant = bytes.to_vec();
                mutant[position] = substitute;
                let delivery = h.receiver.receive(&mutant, now());
                // Refused, or deferred (a changed kid names a key not
                // pinned): never accepted, and nothing is written.
                assert!(
                    matches!(delivery, Delivery::Rejected(_) | Delivery::Deferred(_)),
                    "position {position}, substitute {}: {delivery:?}",
                    char::from(substitute)
                );
                tried += 1;
            }
        }
        assert!(tried > 1000, "{tried}");
        h.assert_untouched();
    }
}
