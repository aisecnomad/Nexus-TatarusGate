//! Events that are accepted, and what each one writes.

use serde_json::json;
use tatarus_core::UnixMillis;
use tatarus_idp_events::event_types::{CAEP_SESSION_REVOKED, RISC_ACCOUNT_PURGED, SCIM_DEACTIVATE};
use tatarus_idp_events::{Cause, Delivery, Dependency};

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
            json!({"format":"scim","uri":"/Users/directory-42","externalId":"untrusted-hint"}),
            "jti-scim",
        ),
    );
    accepted(h.receive(&token));
    let writes = h.sink.writes();
    assert_eq!(writes[0].cause, Cause::UserDisabled);
    assert_eq!(writes[0].user, handle_of(OKTA_TENANT, OKTA_USERS, "u-scim"));
}

#[test]
fn claims_the_receiver_does_not_read_do_not_stop_an_event() {
    // Optional transaction, timing and reason fields do not change the user.
    let h = Harness::new();
    let mut c = claims(
        OKTA,
        CAEP_SESSION_REVOKED,
        iss_sub(OKTA_USERS, "u-extra"),
        "jti-extra",
    );
    c["txn"] = json!("8675309");
    c["toe"] = json!(NOW_SECS - 30);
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
    // Issuer B's window is ten minutes; the skew is thirty seconds, the
    // outside-party rule (CR-18).
    let h = Harness::new();
    let at = |iat: i64, jti: &str| {
        let mut c = claims(ENTRA, CAEP_SESSION_REVOKED, iss_sub(ENTRA, jti), jti);
        c["iat"] = json!(iat);
        sign(&keys().entra, &header(&keys().entra), &c)
    };
    accepted(h.receive(&at(NOW_SECS - 600, "edge-old")));
    accepted(h.receive(&at(NOW_SECS + 30, "edge-new")));
    assert!(matches!(
        h.receive(&at(NOW_SECS + 31, "past-edge-new")),
        Delivery::Deferred(_)
    ));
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
fn ssf_refuses_a_top_level_sub_even_when_it_names_the_same_person() {
    // Final SSF §4.1.2 prohibits the JWT sub claim for these event types.
    let h = Harness::new();
    let mut c = claims(
        ENTRA,
        CAEP_SESSION_REVOKED,
        iss_sub(ENTRA, "u-same"),
        "e-sub",
    );
    c["sub"] = json!("u-same");
    assert_eq!(
        h.receive(&sign(&keys().entra, &header(&keys().entra), &c)),
        Delivery::Rejected(tatarus_idp_events::Rejection::AmbiguousSubject)
    );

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

#[test]
fn scim_lookup_is_scoped_to_the_transmitter_and_tenant_and_uses_only_an_enrolled_user() {
    let h = Harness::new();
    let subject =
        json!({"format":"scim", "uri":"/Users/directory-42", "id":"other", "externalId":"another"});
    for (tx, signer) in [
        (OKTA, &keys().okta_current as &dyn Signer),
        (ENTRA, &keys().entra as &dyn Signer),
    ] {
        let c = claims(tx, SCIM_DEACTIVATE, subject.clone(), "same-delivery-id");
        accepted(h.receive(&sign(signer, &header(signer), &c)));
    }
    let writes = h.sink.writes();
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0].user, handle_of(OKTA_TENANT, OKTA_USERS, "u-scim"));
    assert_eq!(
        writes[1].user,
        handle_of(ENTRA_TENANT, ENTRA, "distinct-enrolled-person")
    );
    assert_ne!(writes[0].tenant, writes[1].tenant);
}

#[test]
fn unmapped_and_out_of_scope_scim_resources_make_no_write() {
    use tatarus_idp_events::Rejection;
    let h = Harness::new();
    for (uri, result) in [
        (
            "/Users/unknown",
            Delivery::Rejected(Rejection::SubjectNotEnrolled),
        ),
        (
            "/Groups/directory-42",
            Delivery::Rejected(Rejection::SubjectNotEnrolled),
        ),
        (
            "/Users/misconfigured",
            Delivery::Unavailable(Dependency::SubjectResolver),
        ),
        (
            "https://example.invalid/Users/42",
            Delivery::Rejected(Rejection::MalformedClaims),
        ),
        (
            "//other/Users/42",
            Delivery::Rejected(Rejection::MalformedClaims),
        ),
        (
            "/Users/42?other=1",
            Delivery::Rejected(Rejection::MalformedClaims),
        ),
        (
            "/Groups/../Users/42",
            Delivery::Rejected(Rejection::MalformedClaims),
        ),
    ] {
        let c = claims(
            OKTA,
            SCIM_DEACTIVATE,
            json!({"format":"scim", "uri":uri, "externalId":"u-scim"}),
            "case",
        );
        assert_eq!(
            h.receive(&sign(
                &keys().okta_current,
                &header(&keys().okta_current),
                &c
            )),
            result
        );
    }
    let wrong_format = claims(
        OKTA,
        SCIM_DEACTIVATE,
        iss_sub(OKTA_USERS, "u-scim"),
        "wrong-format",
    );
    assert_eq!(
        h.receive(&sign(
            &keys().okta_current,
            &header(&keys().okta_current),
            &wrong_format
        )),
        Delivery::Rejected(Rejection::SubjectFormatNotAccepted)
    );
    let resource = json!({"format":"scim","uri":"/Users/directory-42"});
    let mut mirrored = claims(OKTA, SCIM_DEACTIVATE, resource.clone(), "nested");
    mirrored["events"][SCIM_DEACTIVATE]["sub_id"] = resource;
    assert_eq!(
        h.receive(&sign(
            &keys().okta_current,
            &header(&keys().okta_current),
            &mirrored
        )),
        Delivery::Rejected(Rejection::AmbiguousSubject)
    );
    h.assert_untouched();
}

#[test]
fn final_ssf_reconciles_the_whole_legacy_subject_and_refuses_any_jwt_exp() {
    use tatarus_idp_events::Rejection;
    let h = Harness::new();
    let key = &keys().okta_current;
    let subject = json!({"format":"complex","user":iss_sub(OKTA_USERS,"known-user"),
                         "device":{"format":"opaque","id":"registered-device"}});
    let mut c = claims(OKTA, CAEP_SESSION_REVOKED, subject.clone(), "old-format");
    c["events"][CAEP_SESSION_REVOKED]["subject"] = subject;
    accepted(h.receive(&sign(key, &header(key), &c)));
    c["jti"] = json!("changed-device");
    c["events"][CAEP_SESSION_REVOKED]["subject"]["device"]["id"] = json!("other");
    assert_eq!(
        h.receive(&sign(key, &header(key), &c)),
        Delivery::Rejected(Rejection::AmbiguousSubject)
    );
    c["events"][CAEP_SESSION_REVOKED] = json!({});
    for exp in [json!(null), json!(NOW_SECS - 60), json!(NOW_SECS + 60)] {
        c["exp"] = exp;
        assert_eq!(
            h.receive(&sign(key, &header(key), &c)),
            Delivery::Rejected(Rejection::MalformedClaims)
        );
    }
    assert_eq!(h.sink.writes().len(), 1);
}

#[test]
fn an_explicit_generic_event_keeps_its_registered_issuer_subject_profile() {
    use tatarus_idp_events::{MemoryReplayStore, Receiver, ReceiverConfig};
    let h = Harness::new();
    let event_type = "urn:example:security:disabled";
    let mut spec = entra_spec();
    spec.events
        .push((event_type.to_owned(), Cause::UserDisabled));
    let cfg = ReceiverConfig::new(AUDIENCE, vec![spec]).unwrap();
    let receiver = Receiver::new(cfg, &h.resolver, &h.sink, MemoryReplayStore::default());
    let mut c = claims(ENTRA, event_type, iss_sub(ENTRA, "person"), "generic");
    c["sub"] = json!("person");
    c["exp"] = json!(NOW_SECS - 60);
    accepted(receiver.receive(
        sign(&keys().entra, &header(&keys().entra), &c).as_bytes(),
        now(),
    ));
    assert_eq!(
        h.sink.writes()[0].user,
        handle_of(ENTRA_TENANT, ENTRA, "person")
    );
}

#[test]
fn zero_negative_and_ancient_caep_event_timestamps_are_rejected() {
    // Covers `CCA-029`: zero, negative, or far-past `event_timestamp` values must
    // be rejected as `MalformedClaims` instead of writing a narrowed revocation cutoff.
    use tatarus_idp_events::Rejection;
    let h = Harness::new();
    let key = &keys().okta_current;
    for (idx, bad_ts) in [0_i64, -5_i64, NOW_SECS - 7 * 86_400]
        .into_iter()
        .enumerate()
    {
        let mut c = claims(
            OKTA,
            CAEP_SESSION_REVOKED,
            iss_sub(OKTA_USERS, "u-ts-check"),
            &format!("bad-ts-{idx}"),
        );
        c["events"][CAEP_SESSION_REVOKED]["event_timestamp"] = json!(bad_ts);
        assert_eq!(
            h.receive(&sign(key, &header(key), &c)),
            Delivery::Rejected(Rejection::MalformedClaims),
            "event_timestamp={bad_ts} must be rejected"
        );
    }
    assert!(h.sink.writes().is_empty());
}

#[test]
fn tg_aud_034_scim_not_enrolled_is_terminal_without_budget_refund_while_outage_retries() {
    use std::sync::atomic::Ordering;
    use tatarus_idp_events::push::{MEDIA_TYPE, PATH, handle};
    use tatarus_idp_events::{
        DeferReason, Deferral, Dependency, MemoryReplayStore, Receiver, ReceiverConfig, Rejection,
    };

    let mut okta = okta_spec();
    okta.writes_per_minute = Some(1);
    let cfg = ReceiverConfig::new(AUDIENCE, vec![okta]).unwrap();
    let resolver = Resolver::default();
    let sink = Sink::default();
    let receiver = Receiver::new(cfg, &resolver, &sink, MemoryReplayStore::default());

    let enrolled = sign(
        &keys().okta_current,
        &header(&keys().okta_current),
        &claims(
            OKTA,
            SCIM_DEACTIVATE,
            json!({"format":"scim","uri":"/Users/directory-42"}),
            "scim-enrolled",
        ),
    );
    let unenrolled = sign(
        &keys().okta_current,
        &header(&keys().okta_current),
        &claims(
            OKTA,
            SCIM_DEACTIVATE,
            json!({"format":"scim","uri":"/Users/unknown"}),
            "scim-unenrolled",
        ),
    );

    // 1. Outage returns 503 and refunds the write budget so the retry succeeds.
    resolver.down.store(true, Ordering::SeqCst);
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(PATH)
        .header(http::header::CONTENT_TYPE, MEDIA_TYPE)
        .body(bytes::Bytes::from(enrolled.clone()))
        .unwrap();
    let (resp, delivery) = handle(&receiver, &req, now());
    assert_eq!(resp.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        delivery,
        Some(Delivery::Unavailable(Dependency::SubjectResolver))
    );
    resolver.down.store(false, Ordering::SeqCst);

    // 2. Unenrolled SCIM returns terminal 400 (NOT infinite 503) and does NOT refund budget.
    let req_unenrolled = http::Request::builder()
        .method(http::Method::POST)
        .uri(PATH)
        .header(http::header::CONTENT_TYPE, MEDIA_TYPE)
        .body(bytes::Bytes::from(unenrolled))
        .unwrap();
    let (resp, delivery) = handle(&receiver, &req_unenrolled, now());
    assert_eq!(resp.status(), http::StatusCode::BAD_REQUEST);
    assert_eq!(
        delivery,
        Some(Delivery::Rejected(Rejection::SubjectNotEnrolled))
    );

    // Budget was consumed by NotEnrolled, so the immediate next delivery hits WriteBudget.
    assert!(matches!(
        receiver.receive(enrolled.as_bytes(), now()),
        Delivery::Deferred(Deferral {
            reason: DeferReason::WriteBudget,
            ..
        })
    ));
    // Once budget refills 60 s later, the enrolled SCIM deactivation succeeds.
    accepted(receiver.receive(enrolled.as_bytes(), UnixMillis::from_secs(NOW_SECS + 60)));
    assert_eq!(sink.writes().len(), 1);
}

#[test]
fn out_of_scope_scim_mismatch_consumes_write_budget_without_refund() {
    use tatarus_idp_events::{
        DeferReason, Deferral, Dependency, MemoryReplayStore, Receiver, ReceiverConfig,
    };

    let mut okta = okta_spec();
    okta.writes_per_minute = Some(1);
    let cfg = ReceiverConfig::new(AUDIENCE, vec![okta]).unwrap();
    let resolver = Resolver::default();
    let sink = Sink::default();
    let receiver = Receiver::new(cfg, &resolver, &sink, MemoryReplayStore::default());

    let misconfigured = sign(
        &keys().okta_current,
        &header(&keys().okta_current),
        &claims(
            OKTA,
            SCIM_DEACTIVATE,
            json!({"format":"scim","uri":"/Users/misconfigured"}),
            "scim-cross-issuer-1",
        ),
    );
    let misconfigured_2 = sign(
        &keys().okta_current,
        &header(&keys().okta_current),
        &claims(
            OKTA,
            SCIM_DEACTIVATE,
            json!({"format":"scim","uri":"/Users/misconfigured"}),
            "scim-cross-issuer-2",
        ),
    );

    // First delivery returns retryable 503 (`CCA-027`) without refunding write budget.
    assert_eq!(
        receiver.receive(misconfigured.as_bytes(), now()),
        Delivery::Unavailable(Dependency::SubjectResolver)
    );
    // Immediate flood from the same transmitter is throttled by WriteBudget.
    assert!(matches!(
        receiver.receive(misconfigured_2.as_bytes(), now()),
        Delivery::Deferred(Deferral {
            reason: DeferReason::WriteBudget,
            ..
        })
    ));
    assert!(sink.writes().is_empty());
}
