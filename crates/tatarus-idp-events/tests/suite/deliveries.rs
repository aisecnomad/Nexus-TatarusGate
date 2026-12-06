//! Events that are accepted, and what each one writes.

use serde_json::json;
use tatarus_core::UnixMillis;
use tatarus_idp_events::event_types::{CAEP_SESSION_REVOKED, RISC_ACCOUNT_PURGED, SCIM_DEACTIVATE};
use tatarus_idp_events::{Cause, Delivery};

use crate::common::*;

fn accepted(delivery: Delivery) -> tatarus_idp_events::Accepted {
    match delivery {
        Delivery::Accepted(accepted) => accepted,
        other @ (Delivery::Rejected(_) | Delivery::Deferred(_) | Delivery::Unavailable(_)) => {
            panic!("expected Accepted, got {other:?}")
        }
    }
}

#[test]
fn an_es256_session_revocation_writes_the_user_in_the_issuers_tenant() {
    let h = Harness::new();
    let outcome = accepted(h.receive(&okta_session_revoked("00u1abcd", "jti-1")));

    let expected = handle_of(OKTA_TENANT, OKTA_USERS, "00u1abcd");
    let writes = h.sink.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].tenant.as_str(), OKTA_TENANT);
    assert_eq!(writes[0].user, expected);
    assert_eq!(writes[0].cause, Cause::SessionRevoked);
    assert_eq!(writes[0].issuer.as_str(), "okta-prod");

    assert_eq!(outcome.user, Some(expected));
    assert_eq!(outcome.tenant.as_str(), OKTA_TENANT);
    assert_eq!(outcome.cause, Cause::SessionRevoked);
    assert!(!outcome.repeat);
    assert!(outcome.replay_recorded);
}

#[test]
fn an_rs256_account_disablement_writes_the_user_of_the_other_tenant() {
    let h = Harness::new();
    let outcome = accepted(h.receive(&entra_account_disabled(
        "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ",
        "e-1",
    )));
    let writes = h.sink.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].tenant.as_str(), ENTRA_TENANT);
    assert_eq!(
        writes[0].user,
        handle_of(
            ENTRA_TENANT,
            ENTRA,
            "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ"
        )
    );
    assert_eq!(writes[0].cause, Cause::UserDisabled);
    assert_eq!(outcome.issuer.as_str(), "entra-globex");
}

#[test]
fn a_deletion_records_its_own_cause() {
    let h = Harness::new();
    let token = sign(
        &keys().entra,
        &header(&keys().entra),
        &claims(ENTRA, RISC_ACCOUNT_PURGED, iss_sub(ENTRA, "u-9"), "e-purge"),
    );
    accepted(h.receive(&token));
    assert_eq!(h.sink.writes()[0].cause, Cause::UserDeleted);
    assert_eq!(Cause::UserDeleted.reason_code(), "idp_user_deleted");
}

#[test]
fn a_complex_subject_is_read_through_its_user_member() {
    let h = Harness::new();
    let sub_id = json!({
        "format": "complex",
        "session": { "format": "opaque", "id": "102030" },
        "user": iss_sub(OKTA_USERS, "00u-complex"),
        "tenant": { "format": "opaque", "id": "this is not the tenant that counts" },
    });
    let token = sign(
        &keys().okta_current,
        &header(&keys().okta_current),
        &claims(OKTA, CAEP_SESSION_REVOKED, sub_id, "jti-complex"),
    );
    accepted(h.receive(&token));
    let writes = h.sink.writes();
    assert_eq!(
        writes[0].user,
        handle_of(OKTA_TENANT, OKTA_USERS, "00u-complex")
    );
    assert_eq!(writes[0].tenant.as_str(), OKTA_TENANT);
}

#[test]
fn both_keys_of_a_rotation_are_accepted_by_their_kid() {
    let h = Harness::new();
    for (signer, jti) in [
        (&keys().okta_current, "rot-1"),
        (&keys().okta_next, "rot-2"),
    ] {
        let token = sign(
            signer,
            &header(signer),
            &claims(OKTA, CAEP_SESSION_REVOKED, iss_sub(OKTA_USERS, jti), jti),
        );
        accepted(h.receive(&token));
    }
    assert_eq!(h.sink.writes().len(), 2);
}

#[test]
fn an_issuer_with_one_key_and_no_kid_ignores_a_kid_in_the_header() {
    // With one pinned key there is nothing to choose, and an unauthenticated
    // kid must not be able to make the receiver refuse or pick another key.
    let h = Harness::new();
    let mut hdr = header(&keys().entra);
    hdr["kid"] = json!("anything-at-all");
    let token = sign(
        &keys().entra,
        &hdr,
        &claims(
            ENTRA,
            CAEP_SESSION_REVOKED,
            iss_sub(ENTRA, "u-kid"),
            "e-kid",
        ),
    );
    accepted(h.receive(&token));
}

#[test]
fn an_audience_array_that_names_this_receiver_is_accepted() {
    let h = Harness::new();
    let mut c = claims(
        OKTA,
        CAEP_SESSION_REVOKED,
        iss_sub(OKTA_USERS, "u-aud"),
        "jti-aud",
    );
    c["aud"] = json!(["https://other.example", AUDIENCE]);
    accepted(h.receive(&sign(
        &keys().okta_current,
        &header(&keys().okta_current),
        &c,
    )));
}

#[test]
fn the_media_type_in_typ_may_be_written_out_and_in_any_case() {
    let h = Harness::new();
    for (typ, jti) in [
        ("application/secevent+jwt", "typ-1"),
        ("SecEvent+JWT", "typ-2"),
    ] {
        let mut hdr = header(&keys().okta_current);
        hdr["typ"] = json!(typ);
        let c = claims(OKTA, CAEP_SESSION_REVOKED, iss_sub(OKTA_USERS, jti), jti);
        accepted(h.receive(&sign(&keys().okta_current, &hdr, &c)));
    }
}

#[test]
fn a_scim_deactivation_is_a_disablement() {
    let h = Harness::new();
    let token = sign(
        &keys().okta_current,
        &header(&keys().okta_current),
        &claims(
            OKTA,
            SCIM_DEACTIVATE,
            iss_sub(OKTA_USERS, "u-scim"),
            "jti-scim",
        ),
    );
    accepted(h.receive(&token));
    assert_eq!(h.sink.writes()[0].cause, Cause::UserDisabled);
}

#[test]
fn claims_the_receiver_does_not_read_do_not_stop_an_event() {
    // RFC 8417 lets a profile add claims. `txn`, `toe` and an `exp` in the
    // past change nothing: the window on `iat` is what bounds age.
    let h = Harness::new();
    let mut c = claims(
        OKTA,
        CAEP_SESSION_REVOKED,
        iss_sub(OKTA_USERS, "u-extra"),
        "jti-extra",
    );
    c["txn"] = json!("8675309");
    c["toe"] = json!(NOW_SECS - 30);
    c["exp"] = json!(NOW_SECS - 3600);
    c["events"][CAEP_SESSION_REVOKED] = json!({
        "initiating_entity": "admin",
        "reason_admin": { "en": "Terminated" },
        "event_timestamp": NOW_SECS - 30,
    });
    accepted(h.receive(&sign(
        &keys().okta_current,
        &header(&keys().okta_current),
        &c,
    )));
}

#[test]
fn the_window_includes_both_of_its_ends() {
    // Issuer B's window is ten minutes; the skew is one minute.
    let h = Harness::new();
    let at = |iat: i64, jti: &str| {
        let mut c = claims(ENTRA, CAEP_SESSION_REVOKED, iss_sub(ENTRA, jti), jti);
        c["iat"] = json!(iat);
        sign(&keys().entra, &header(&keys().entra), &c)
    };
    accepted(h.receive(&at(NOW_SECS - 600, "edge-old")));
    accepted(h.receive(&at(NOW_SECS + 60, "edge-new")));
}

#[test]
fn a_person_who_never_used_the_gateway_is_still_written() {
    // The handle is a function of the person, so an event cannot be missed
    // by racing the person's first sign-in.
    let h = Harness::new();
    accepted(h.receive(&okta_session_revoked("never-seen-before", "jti-new-user")));
    assert_eq!(h.sink.writes().len(), 1);
}

#[test]
fn the_outcome_carries_the_handle_and_never_the_person() {
    let h = Harness::new();
    let delivery = h.receive(&okta_session_revoked("jane.doe@acme.example", "jti-pii"));
    let text = format!("{delivery:?}");
    assert!(!text.contains("jane"), "{text}");
    assert!(text.contains("usr_"), "{text}");
    let writes = format!("{:?}", h.sink.writes());
    assert!(!writes.contains("jane"), "{writes}");
}

#[test]
fn time_is_the_callers() {
    // The same token is fresh at one time and stale at another; the receiver
    // reads no clock of its own.
    let h = Harness::new();
    let token = entra_account_disabled("u-time", "e-time");
    let later = UnixMillis::from_secs(NOW_SECS + 601);
    assert!(matches!(h.receive_at(&token, later), Delivery::Rejected(_)));
    accepted(h.receive(&token));
}

#[test]
fn a_numericdate_with_a_fraction_or_an_exponent_is_accepted() {
    // Review finding R6: RFC 7519 section 2 lets a NumericDate be
    // non-integer, and RFC 8417 uses it for iat.
    for (iat, jti) in [("1800000000.25", "frac-1"), ("1.8e9", "frac-2")] {
        let h = Harness::new();
        let payload = format!(
            r#"{{"iss":"{OKTA}","aud":"{AUDIENCE}","iat":{iat},"jti":"{jti}","sub_id":{{"format":"iss_sub","iss":"{OKTA_USERS}","sub":"00u-frac"}},"events":{{"{CAEP_SESSION_REVOKED}":{{}}}}}}"#
        );
        let token = sign_raw(
            &keys().okta_current,
            &header(&keys().okta_current).to_string(),
            &payload,
        );
        accepted(h.receive(&token));
    }
}

#[test]
fn a_sub_that_names_the_same_person_of_the_same_issuer_is_accepted() {
    // Review finding R10: RFC 8417 allows `sub` beside `sub_id`. It is read
    // as the subject at the token's issuer, so it is accepted only when the
    // subject's issuer is the token's own and the text is the same.
    let h = Harness::new();
    let mut c = claims(
        ENTRA,
        CAEP_SESSION_REVOKED,
        iss_sub(ENTRA, "u-same"),
        "e-sub",
    );
    c["sub"] = json!("u-same");
    accepted(h.receive(&sign(&keys().entra, &header(&keys().entra), &c)));

    let mut other = claims(
        ENTRA,
        CAEP_SESSION_REVOKED,
        iss_sub(ENTRA, "u-same"),
        "e-sub-2",
    );
    other["sub"] = json!("u-other");
    assert_eq!(
        h.receive(&sign(&keys().entra, &header(&keys().entra), &other)),
        Delivery::Rejected(tatarus_idp_events::Rejection::AmbiguousSubject)
    );
    // Issuer A's users have another issuer than A itself, so a `sub` there
    // cannot be read as the same person.
    let mut okta = claims(
        OKTA,
        CAEP_SESSION_REVOKED,
        iss_sub(OKTA_USERS, "00u-x"),
        "jti-sub",
    );
    okta["sub"] = json!("00u-x");
    assert_eq!(
        h.receive(&sign(
            &keys().okta_current,
            &header(&keys().okta_current),
            &okta
        )),
        Delivery::Rejected(tatarus_idp_events::Rejection::AmbiguousSubject)
    );
}

#[test]
fn a_session_revocation_is_bounded_by_the_event_and_a_disablement_is_not() {
    // Review finding R7: a session revocation covers the trees whose root
    // token was issued at or before the event, not the user's later
    // sign-ins.
    let h = Harness::new();
    let mut c = claims(
        OKTA,
        CAEP_SESSION_REVOKED,
        iss_sub(OKTA_USERS, "00u-logout"),
        "jti-logout",
    );
    c["events"][CAEP_SESSION_REVOKED] =
        json!({ "initiating_entity": "user", "event_timestamp": NOW_SECS - 30 });
    accepted(h.receive(&sign(
        &keys().okta_current,
        &header(&keys().okta_current),
        &c,
    )));
    let written = h.sink.writes();
    assert_eq!(
        written[0].issued_before,
        Some(UnixMillis::from_secs(NOW_SECS - 30))
    );

    // Without an event time, the token's own iat bounds it.
    accepted(h.receive(&okta_session_revoked("00u-no-time", "jti-no-time")));
    assert_eq!(h.sink.writes()[1].issued_before, Some(now()));

    // A disablement covers every tree.
    accepted(h.receive(&entra_account_disabled("u-gone", "e-gone")));
    assert_eq!(h.sink.writes()[2].issued_before, None);
}
