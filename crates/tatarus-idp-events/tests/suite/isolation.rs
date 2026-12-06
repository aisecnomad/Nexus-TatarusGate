//! One tenant's identity provider cannot reach another tenant's users.

use serde_json::json;
use tatarus_idp_events::event_types::CAEP_SESSION_REVOKED;
use tatarus_idp_events::{Delivery, Rejection};

use crate::common::*;

#[test]
fn the_tenant_comes_from_configuration_whatever_the_token_says() {
    // Every place a token could try to name a tenant: a custom claim, the
    // tenant member of a complex subject, and the SPIFFE-like path of an
    // audience. The entry lands in issuer A's tenant all the same.
    let h = Harness::new();
    let sub_id = json!({
        "format": "complex",
        "user": iss_sub(OKTA_USERS, "00u-iso"),
        "tenant": { "format": "opaque", "id": ENTRA_TENANT },
    });
    let mut c = claims(OKTA, CAEP_SESSION_REVOKED, sub_id, "jti-iso");
    c["tenant"] = json!(ENTRA_TENANT);
    c["tid"] = json!(ENTRA_TENANT);
    assert!(matches!(
        h.receive(&sign(
            &keys().okta_current,
            &header(&keys().okta_current),
            &c
        )),
        Delivery::Accepted(_)
    ));
    let writes = h.sink.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].tenant.as_str(), OKTA_TENANT);
}

#[test]
fn an_issuer_cannot_name_users_of_another_tenants_identity_provider() {
    let h = Harness::new();
    let token = sign(
        &keys().okta_current,
        &header(&keys().okta_current),
        &claims(
            OKTA,
            CAEP_SESSION_REVOKED,
            iss_sub(ENTRA, "victim"),
            "jti-cross",
        ),
    );
    assert_eq!(
        h.receive(&token),
        Delivery::Rejected(Rejection::SubjectIssuerNotAllowed)
    );
    h.assert_untouched();
}

#[test]
fn a_key_of_one_issuer_cannot_sign_for_another() {
    // Issuer A's key signs a token that claims issuer B: the receiver checks
    // it under B's pinned key, and it fails.
    let h = Harness::new();
    let mut hdr = header(&keys().okta_current);
    hdr["alg"] = json!("RS256");
    let token = sign(
        &keys().okta_current,
        &hdr,
        &claims(
            ENTRA,
            CAEP_SESSION_REVOKED,
            iss_sub(ENTRA, "victim"),
            "jti-forge",
        ),
    );
    assert_eq!(
        h.receive(&token),
        Delivery::Rejected(Rejection::BadSignature)
    );
    h.assert_untouched();
}

#[test]
fn a_kid_is_scoped_to_its_issuer() {
    // B pins one key without a kid; a token claiming issuer A that names a
    // kid A does not pin is refused before any signature check, whatever key
    // signed it.
    let h = Harness::new();
    let mut hdr = header(&keys().entra);
    hdr["kid"] = json!("entra-key");
    let token = sign(
        &keys().entra,
        &hdr,
        &claims(
            OKTA,
            CAEP_SESSION_REVOKED,
            iss_sub(OKTA_USERS, "00u"),
            "jti-kid",
        ),
    );
    assert!(matches!(
        h.receive(&token),
        Delivery::Deferred(tatarus_idp_events::Deferral {
            reason: tatarus_idp_events::DeferReason::KeyNotPinned,
            ..
        })
    ));
    h.assert_untouched();
}

#[test]
fn the_same_person_in_two_tenants_has_two_handles() {
    // Identical issuer and subject strings in two tenants map to two handles
    // through the tenant, so an entry in one tenant never covers the other.
    assert_ne!(
        handle_of(OKTA_TENANT, ENTRA, "same"),
        handle_of(ENTRA_TENANT, ENTRA, "same")
    );
}
