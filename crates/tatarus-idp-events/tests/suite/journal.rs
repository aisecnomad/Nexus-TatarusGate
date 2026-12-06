//! End to end with the Phase 0 revocation journal: an accepted event leaves a
//! signed, durable user entry, and a gateway's verified copy of the list
//! refuses that user's calls.
//!
//! REV-137 asks that "a sub entry is on the list when the endpoint responds".
//! These tests reopen the journal from disk after the `202`, and replay it
//! into a replica that verifies every record under the authority's entry key.

use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

use tatarus_crypto::{PublicKey, SigningKey};
use tatarus_idp_events::push::{MEDIA_TYPE, PATH, handle};
use tatarus_idp_events::{
    MemoryReplayStore, Receiver, RevocationSink, Unavailable, UserRevocation,
};
use tatarus_revocation_state::revocation::{Authority, Kill, Kind, Operation, Replica, Selector};
use tatarus_revocation_state::signing_key_from_seed;

use crate::common::*;

const CLUSTER: &str = "cluster-a";
/// The authority signs entries and heartbeats with two different keys
/// (REV-062), so that a component that can publish entries cannot vouch that
/// the list is current.
const ENTRY_SEED: [u8; 32] = [0x5a; 32];
const FRESHNESS_SEED: [u8; 32] = [0xa5; 32];

/// A signing key cannot be cloned, so each is made again from its seed
/// wherever it is needed.
fn entry_key() -> SigningKey {
    signing_key_from_seed(&ENTRY_SEED).unwrap()
}

fn freshness_key() -> SigningKey {
    signing_key_from_seed(&FRESHNESS_SEED).unwrap()
}

/// The one place that opens the journal and builds a replica, so a change to
/// those constructors touches two lines here.
fn open_authority(path: &Path) -> Authority {
    Authority::open(path, CLUSTER, entry_key(), freshness_key()).unwrap()
}

fn replica(entry: &PublicKey, freshness: &PublicKey) -> Replica {
    Replica::new(CLUSTER, entry.clone(), freshness.clone()).unwrap()
}

/// The Revocation service's side of the port: a user entry, owned by the
/// issuer that caused it, with the cause as its reason.
struct JournalSink(Mutex<Authority>);

impl RevocationSink for JournalSink {
    fn revoke_user(&self, revocation: &UserRevocation) -> Result<(), Unavailable> {
        let kill = Kill {
            selector: Selector {
                tenant: revocation.tenant.as_str().to_owned(),
                kind: Kind::User,
                value: revocation.user.as_str().to_owned(),
            },
            owner: format!("idp:{}", revocation.issuer),
            reason_code: revocation.cause.reason_code().to_owned(),
        };
        // `Authority::kill` returns once the record is synced to disk, and
        // returns the existing record for a user already on the list.
        self.0
            .lock()
            .unwrap()
            .kill(kill)
            .map(|_| ())
            .map_err(|_| Unavailable)
    }
}

fn user_selector(tenant: &str, user: &str) -> Selector {
    Selector {
        tenant: tenant.to_owned(),
        kind: Kind::User,
        value: user.to_owned(),
    }
}

#[test]
fn an_accepted_event_is_a_durable_signed_entry_and_the_gateway_refuses_the_user() {
    assert_durable_user_revocation(
        okta_session_revoked("00u-journal", "jti-journal"),
        "00u-journal",
        "idp_session_revoked",
    );
}

#[test]
fn scim_deactivation_survives_reopen_and_refuses_the_enrolled_oidc_user() {
    let subject = serde_json::json!({"format":"scim","uri":"/Users/directory-42","externalId":"someone-else"});
    let key = &keys().okta_current;
    let c = claims(
        OKTA,
        tatarus_idp_events::event_types::SCIM_DEACTIVATE,
        subject,
        "scim-journal",
    );
    assert_durable_user_revocation(sign(key, &header(key), &c), "u-scim", "idp_user_disabled");
}

fn assert_durable_user_revocation(token: String, subject: &str, reason: &str) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path).unwrap();

    let resolver = Resolver::default();
    let sink = JournalSink(Mutex::new(open_authority(&path)));
    let receiver = Receiver::new(config(), &resolver, &sink, MemoryReplayStore::default());

    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(PATH)
        .header(http::header::CONTENT_TYPE, MEDIA_TYPE)
        .body(bytes::Bytes::from(token))
        .unwrap();
    let (response, _) = handle(&receiver, &request, now());
    assert_eq!(response.status(), http::StatusCode::ACCEPTED);

    // Close the writer and read the journal back from disk, verifying every
    // record under the authority's key.
    drop(receiver);
    drop(sink);
    let reopened = open_authority(&path);
    let record = reopened.entry_after(0).unwrap().expect("one entry on disk");
    let user = handle_of(OKTA_TENANT, OKTA_USERS, subject);
    assert_eq!(
        record.body.payload.selector,
        user_selector(OKTA_TENANT, user.as_str())
    );
    assert_eq!(record.body.payload.owner, "idp:okta-prod");
    assert_eq!(record.body.payload.reason_code, reason);
    assert!(reopened.entry_after(1).unwrap().is_none());

    // A gateway's replica verifies the record and refuses the user, while
    // another user of the same tenant is not listed.
    let mut gateway = replica(&entry_key().public_key(), &freshness_key().public_key());
    gateway.apply_entry(record).unwrap();
    let view = gateway
        .view(
            &[user_selector(OKTA_TENANT, user.as_str())],
            None,
            Instant::now(),
        )
        .unwrap();
    assert!(view.listed);
    assert!(
        gateway
            .check(
                &[user_selector(OKTA_TENANT, user.as_str())],
                Operation::ReadOnly,
                true,
                Instant::now()
            )
            .is_err()
    );
    let other = handle_of(OKTA_TENANT, OKTA_USERS, "00u-someone-else");
    let view = gateway
        .view(
            &[user_selector(OKTA_TENANT, other.as_str())],
            None,
            Instant::now(),
        )
        .unwrap();
    assert!(!view.listed);
}

#[test]
fn two_events_for_one_user_leave_one_entry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path).unwrap();
    let resolver = Resolver::default();
    let sink = JournalSink(Mutex::new(open_authority(&path)));
    let receiver = Receiver::new(config(), &resolver, &sink, MemoryReplayStore::default());

    // A session revocation and then a deactivation of the same person: two
    // distinct tokens, both accepted, one entry.
    let first = okta_session_revoked("00u-twice", "jti-twice-1");
    let second = sign(
        &keys().okta_current,
        &header(&keys().okta_current),
        &claims(
            OKTA,
            tatarus_idp_events::event_types::RISC_ACCOUNT_DISABLED,
            iss_sub(OKTA_USERS, "00u-twice"),
            "jti-twice-2",
        ),
    );
    for token in [first, second] {
        assert!(matches!(
            receiver.receive(token.as_bytes(), now()),
            tatarus_idp_events::Delivery::Accepted(_)
        ));
    }
    drop(receiver);
    drop(sink);
    let reopened = open_authority(&path);
    assert!(reopened.entry_after(0).unwrap().is_some());
    assert!(
        reopened.entry_after(1).unwrap().is_none(),
        "one user, one entry"
    );
}
