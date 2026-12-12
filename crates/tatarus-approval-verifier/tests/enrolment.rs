//! The enrolment ceremony (`APR-017`, `APR-018`, `KEY-084`, `KEY-086`):
//! grants in, registration challenges out, attestations verified, and the
//! document the Registry signers take.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::{
    AttestationOptions, BuiltAttestation, RP_ID, T0, TestWorld, Transport, build_es256_attestation,
    enrolment_grant, group_hold_wire, loopback, payment_enrolment_grant, signed_grant,
};
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use tatarus_approval::RelyingParty;
use tatarus_approval_verifier::enrol::{document_digest, is_session_token};
use tatarus_approval_verifier::{
    ApproverEnrolment, AttestationError, AttestationOutcome, AttestationSubmission, DeskApi,
    DeskLimits, ENROLMENT_GRANT_PAYLOAD_TYPE, EnrolError, EnrolmentApi, EnrolmentDesk,
    EnrolmentGrant, EnrolmentLimits, EnrolmentOpened, EnrolmentState, EnrolmentStatus, LocalDesk,
    Notifier,
};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Clock, ManualClock, TrustDomain};
use tatarus_crypto::{
    Secret, SignatureAlgorithm, SigningKey, b64url_decode_strict, b64url_encode, sha256,
};
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, PeerIdentity, ServerLimits, ServerTlsPolicy,
    serve, server_config,
};
use tatarus_registry::{Credential, CredentialId};
use tokio::sync::oneshot;

const TEN_MINUTES: Duration = Duration::from_secs(600);
const CREDENTIAL_ID: [u8; 32] = [0x5c; 32];

fn rp() -> RelyingParty {
    RelyingParty::new(common::ORIGIN, RP_ID).unwrap()
}

fn bridge() -> SigningKey {
    SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap()
}

fn authenticator() -> SigningKey {
    SigningKey::generate(SignatureAlgorithm::Es256).unwrap()
}

fn desk(
    world: Option<&TestWorld>,
    clock: &Arc<ManualClock>,
    bridge: &SigningKey,
    limits: EnrolmentLimits,
) -> EnrolmentDesk {
    let desk = EnrolmentDesk::new(rp(), bridge.public_key(), clock.clone(), limits);
    match world {
        Some(world) => desk.with_registry(world.registry_with(|_| {})),
        None => desk,
    }
}

/// Opens a session for `person` with a grant issued now and good for ten
/// minutes.
fn open(
    desk: &EnrolmentDesk,
    clock: &ManualClock,
    bridge: &SigningKey,
    person: &str,
    number: u8,
) -> Result<EnrolmentOpened, EnrolError> {
    let now = clock.now();
    desk.open(&enrolment_grant(
        bridge,
        person,
        common::ORIGIN,
        now,
        now.plus(TEN_MINUTES),
        number,
    ))
}

fn submission(built: &BuiltAttestation, credential_id: &[u8]) -> AttestationSubmission {
    AttestationSubmission {
        credential_id: b64url_encode(credential_id),
        attestation_object: b64url_encode(&built.attestation_object),
        client_data_json: b64url_encode(&built.client_data_json),
    }
}

/// Asks for a challenge and answers it with `key`, as the page would, after
/// `adjust` has had its way with the authenticator's answer.
fn attest(
    desk: &EnrolmentDesk,
    session: &str,
    key: &SigningKey,
    credential_id: &[u8],
    adjust: impl FnOnce(&mut AttestationOptions<'_>),
) -> Result<AttestationOutcome, EnrolError> {
    let challenge = desk.challenge(session)?;
    let challenge = b64url_decode_strict(&challenge.challenge).unwrap();
    let mut options = AttestationOptions::standard(&challenge);
    adjust(&mut options);
    let built = build_es256_attestation(&rp(), key, credential_id, &options);
    desk.attest(session, submission(&built, credential_id))
}

#[test]
fn a_grant_opens_a_session_and_an_attestation_yields_the_registry_record() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let desk = desk(Some(&world), &clock, &bridge, EnrolmentLimits::default());

    let opened = open(&desk, &clock, &bridge, "person:erin", 1).unwrap();
    assert_eq!(opened.person, "person:erin");
    assert!(is_session_token(&opened.session));
    assert_eq!(
        opened.page_url,
        format!("{}/enrol/{}", common::ORIGIN, opened.session)
    );
    assert_eq!(opened.expires_at, T0.plus(TEN_MINUTES));
    assert_eq!(desk.held(), 1);
    let status = desk.status(&opened.session).unwrap();
    assert_eq!(status.state, EnrolmentState::Open);
    assert!(status.document.is_none());
    assert!(status.document_sha256.is_none());

    let page = desk.page(&opened.session).unwrap();
    assert_eq!(page.rp_id, RP_ID);
    assert_eq!(page.person, "person:erin");
    assert_eq!(page.state, EnrolmentState::Open);
    assert_eq!(page.expires_in_ms, 600_000);

    let challenge = desk.challenge(&opened.session).unwrap();
    assert_eq!(challenge.rp_id, RP_ID);
    assert_eq!(challenge.algorithms, vec![-7]);
    assert_eq!(challenge.user_name, "person:erin");
    assert_eq!(
        b64url_decode_strict(&challenge.user_id).unwrap(),
        sha256(b"person:erin").as_bytes()
    );
    assert_eq!(
        b64url_decode_strict(&challenge.challenge).unwrap().len(),
        32
    );
    assert_eq!(
        desk.status(&opened.session).unwrap().state,
        EnrolmentState::Challenged
    );

    let key = authenticator();
    clock.advance(Duration::from_secs(20));
    let outcome = attest(&desk, &opened.session, &key, &CREDENTIAL_ID, |_| {}).unwrap();
    assert_eq!(outcome.state, EnrolmentState::Attested);
    assert_eq!(outcome.credential_id, b64url_encode(&CREDENTIAL_ID));

    let status = desk.status(&opened.session).unwrap();
    assert_eq!(status.state, EnrolmentState::Attested);
    let document = status.document.clone().unwrap();
    assert_eq!(document.approver.person.as_str(), "person:erin");
    assert!(document.approver.user.is_none());
    assert!(!document.approver.revoked);
    assert_eq!(document.approver.credentials.len(), 1);
    let credential = &document.approver.credentials[0];
    assert_eq!(
        credential.credential_id.as_str(),
        b64url_encode(&CREDENTIAL_ID)
    );
    assert_eq!(credential.public_key, key.public_key());
    assert_eq!(credential.rp_id, RP_ID);
    assert_eq!(credential.enrolled_at, T0.plus(Duration::from_secs(20)));
    assert_eq!(document.aaguid, "a1".repeat(16));
    assert_eq!(document.sign_count, 0);
    assert_eq!(document.attestation_format, "none");
    assert!(document.registry_checked);
    assert!(document.replaces.is_empty());
    assert!(document.grant_sha256.starts_with("sha256:"));

    // The digest is the SHA-256 of the canonical document, reported the same
    // way everywhere, and stable through a round trip as JSON.
    let digest = document_digest(&document).unwrap();
    assert_eq!(digest, sha256(&canonical_bytes_of(&document).unwrap()));
    assert_eq!(status.document_sha256, Some(digest.to_prefixed()));
    assert_eq!(outcome.document_sha256, digest.to_prefixed());
    let round_trip: ApproverEnrolment =
        serde_json::from_str(&serde_json::to_string(&document).unwrap()).unwrap();
    assert_eq!(round_trip, document);
    assert_eq!(document_digest(&round_trip).unwrap(), digest);
    // The approver record is exactly what a Registry file carries.
    let json = serde_json::to_value(&document.approver).unwrap();
    assert_eq!(json["person"], "person:erin");
    assert_eq!(json["credentials"][0]["rp_id"], RP_ID);
    assert_eq!(json["credentials"][0]["public_key"]["kty"], "EC");

    // An attested session takes no further step.
    assert!(matches!(
        desk.challenge(&opened.session),
        Err(EnrolError::SessionClosed("attested"))
    ));
    assert!(matches!(
        attest(&desk, &opened.session, &key, &CREDENTIAL_ID, |_| {}),
        Err(EnrolError::SessionClosed("attested"))
    ));
    // The state and the document stay readable.
    let again: EnrolmentStatus = desk.status(&opened.session).unwrap();
    assert_eq!(again, status);
}

#[test]
fn packed_self_attestation_is_accepted_and_other_formats_are_refused() {
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let desk = desk(None, &clock, &bridge, EnrolmentLimits::default());
    let key = authenticator();

    let packed = open(&desk, &clock, &bridge, "person:erin", 1).unwrap();
    let outcome = attest(&desk, &packed.session, &key, &CREDENTIAL_ID, |options| {
        options.format = "packed";
    })
    .unwrap();
    assert_eq!(outcome.state, EnrolmentState::Attested);
    let document = desk.status(&packed.session).unwrap().document.unwrap();
    assert_eq!(document.attestation_format, "packed");
    // Without a Registry the document says so, and names nothing replaced.
    assert!(!document.registry_checked);
    assert!(document.replaces.is_empty());

    let other = open(&desk, &clock, &bridge, "person:erin", 2).unwrap();
    assert!(matches!(
        attest(&desk, &other.session, &key, &CREDENTIAL_ID, |options| {
            options.format = "fido-u2f";
        }),
        Err(EnrolError::Attestation(AttestationError::UnsupportedFormat))
    ));
    assert!(matches!(
        attest(&desk, &other.session, &key, &CREDENTIAL_ID, |options| {
            options.format = "tpm";
        }),
        Err(EnrolError::Attestation(AttestationError::UnsupportedFormat))
    ));
}

#[test]
fn attestations_that_do_not_match_the_ceremony_are_refused() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let limits = EnrolmentLimits {
        max_refused_attestations: 100,
        ..EnrolmentLimits::default()
    };
    let desk = desk(Some(&world), &clock, &bridge, limits);
    let key = authenticator();
    let opened = open(&desk, &clock, &bridge, "person:erin", 1).unwrap();
    let session = opened.session.as_str();

    let refused = |adjust: &dyn Fn(&mut AttestationOptions<'_>)| {
        attest(&desk, session, &key, &CREDENTIAL_ID, adjust).unwrap_err()
    };
    assert!(matches!(
        refused(&|options| options.origin = "https://evil.example"),
        EnrolError::Attestation(AttestationError::OriginMismatch)
    ));
    assert!(matches!(
        refused(&|options| options.origin = "https://approve.eval.example:8443"),
        EnrolError::Attestation(AttestationError::OriginMismatch)
    ));
    const STALE: [u8; 32] = [0x11; 32];
    assert!(matches!(
        refused(&|options| options.challenge = &STALE),
        EnrolError::Attestation(AttestationError::ChallengeMismatch)
    ));
    assert!(matches!(
        refused(&|options| options.ceremony_type = "webauthn.get"),
        EnrolError::Attestation(AttestationError::WrongCeremonyType)
    ));
    assert!(matches!(
        refused(&|options| options.flags = 0x41),
        EnrolError::Attestation(AttestationError::UserNotVerified)
    ));
    assert!(matches!(
        refused(&|options| options.flags = 0x44),
        EnrolError::Attestation(AttestationError::UserNotPresent)
    ));
    assert!(matches!(
        refused(&|options| options.flags = 0x05),
        EnrolError::Attestation(AttestationError::NoAttestedCredential)
    ));
    // A backup-eligible credential is not bound to the device (`KEY-084`).
    assert!(matches!(
        refused(&|options| options.flags = 0x4d),
        EnrolError::Attestation(AttestationError::NotDeviceBound)
    ));
    // Ed25519 is refused because the Registry loader accepts ES256 alone.
    assert!(matches!(
        refused(&|options| options.cose_alg = -8),
        EnrolError::Attestation(AttestationError::UnsupportedAlgorithm)
    ));

    // A credential identifier outside 16..=1023 bytes, and one that is not
    // the attested one.
    assert!(matches!(
        attest(&desk, session, &key, &[0x5c; 1024], |_| {}),
        Err(EnrolError::Attestation(
            AttestationError::CredentialIdLength
        ))
    ));
    assert!(matches!(
        attest(&desk, session, &key, &[0x5c; 15], |_| {}),
        Err(EnrolError::Attestation(
            AttestationError::CredentialIdLength
        ))
    ));
    let challenge = b64url_decode_strict(&desk.challenge(session).unwrap().challenge).unwrap();
    let built = build_es256_attestation(
        &rp(),
        &key,
        &CREDENTIAL_ID,
        &AttestationOptions::standard(&challenge),
    );
    assert!(matches!(
        desk.attest(session, submission(&built, &[0x5d; 32])),
        Err(EnrolError::Attestation(
            AttestationError::CredentialIdMismatch
        ))
    ));

    // Fields that do not decode are refused before anything is looked at.
    let mut malformed = submission(&built, &CREDENTIAL_ID);
    malformed.attestation_object = "not base64url!".to_owned();
    assert!(matches!(
        desk.attest(session, malformed),
        Err(EnrolError::Malformed("attestation_object"))
    ));
    let mut malformed = submission(&built, &CREDENTIAL_ID);
    malformed.client_data_json = String::new();
    assert!(matches!(
        desk.attest(session, malformed),
        Err(EnrolError::Malformed("client_data_json"))
    ));

    // A challenge is single use and dies after five minutes; a session
    // without one takes no attestation.
    desk.challenge(session).unwrap();
    clock.advance(Duration::from_secs(301));
    assert!(matches!(
        desk.attest(session, submission(&built, &CREDENTIAL_ID)),
        Err(EnrolError::Attestation(AttestationError::NoChallenge))
    ));
    let fresh = open(&desk, &clock, &bridge, "person:erin", 2).unwrap();
    assert!(matches!(
        desk.attest(&fresh.session, submission(&built, &CREDENTIAL_ID)),
        Err(EnrolError::Attestation(AttestationError::NoChallenge))
    ));
    assert!(matches!(
        desk.attest("not-a-session", submission(&built, &CREDENTIAL_ID)),
        Err(EnrolError::UnknownSession)
    ));

    // After all of that, a conforming answer still enrols.
    let outcome = attest(&desk, session, &key, &CREDENTIAL_ID, |_| {}).unwrap();
    assert_eq!(outcome.state, EnrolmentState::Attested);
}

#[test]
fn too_many_refused_attestations_void_the_session() {
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let limits = EnrolmentLimits {
        max_refused_attestations: 3,
        ..EnrolmentLimits::default()
    };
    let desk = desk(None, &clock, &bridge, limits);
    let key = authenticator();
    let opened = open(&desk, &clock, &bridge, "person:erin", 1).unwrap();
    let wrong = |options: &mut AttestationOptions<'_>| options.origin = "https://evil.example";
    for _ in 0..2 {
        assert!(matches!(
            attest(&desk, &opened.session, &key, &CREDENTIAL_ID, wrong),
            Err(EnrolError::Attestation(AttestationError::OriginMismatch))
        ));
    }
    assert!(matches!(
        attest(&desk, &opened.session, &key, &CREDENTIAL_ID, wrong),
        Err(EnrolError::Exhausted)
    ));
    assert_eq!(
        desk.status(&opened.session).unwrap().state,
        EnrolmentState::Void
    );
    assert!(matches!(
        desk.challenge(&opened.session),
        Err(EnrolError::SessionClosed("void"))
    ));
    assert!(matches!(
        attest(&desk, &opened.session, &key, &CREDENTIAL_ID, |_| {}),
        Err(EnrolError::SessionClosed("void"))
    ));
    assert_eq!(
        desk.page(&opened.session).unwrap().state,
        EnrolmentState::Void
    );
}

#[test]
fn grants_are_verified_before_a_session_opens() {
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let desk = desk(None, &clock, &bridge, EnrolmentLimits::default());
    let other = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let soon = T0.plus(TEN_MINUTES);

    let grant = |signer: &SigningKey, origin: &str, issued, expires, number: u8| {
        enrolment_grant(signer, "person:erin", origin, issued, expires, number)
    };
    assert!(matches!(
        desk.open(&grant(&other, common::ORIGIN, T0, soon, 1)),
        Err(EnrolError::GrantRefused("signature"))
    ));
    assert!(matches!(
        desk.open(&grant(&bridge, "https://evil.example", T0, soon, 1)),
        Err(EnrolError::GrantRefused("origin"))
    ));
    assert!(matches!(
        desk.open(&grant(
            &bridge,
            "https://approve.eval.example/",
            T0,
            soon,
            1
        )),
        Err(EnrolError::GrantRefused("origin"))
    ));
    assert!(matches!(
        desk.open(&grant(
            &bridge,
            common::ORIGIN,
            T0.minus(Duration::from_secs(1200)),
            T0.minus(TEN_MINUTES),
            1
        )),
        Err(EnrolError::GrantRefused("expired"))
    ));
    // A grant that never was valid is a lifetime error, not an expiry.
    assert!(matches!(
        desk.open(&grant(&bridge, common::ORIGIN, T0, T0, 1)),
        Err(EnrolError::GrantRefused("lifetime"))
    ));
    assert!(matches!(
        desk.open(&grant(
            &bridge,
            common::ORIGIN,
            T0,
            T0.plus(Duration::from_secs(2 * 3600)),
            1
        )),
        Err(EnrolError::GrantRefused("lifetime"))
    ));
    assert!(matches!(
        desk.open(&grant(&bridge, common::ORIGIN, soon, T0, 1)),
        Err(EnrolError::GrantRefused("lifetime"))
    ));
    assert!(matches!(
        desk.open(&grant(
            &bridge,
            common::ORIGIN,
            T0.plus(Duration::from_secs(300)),
            T0.plus(Duration::from_secs(900)),
            1
        )),
        Err(EnrolError::GrantRefused("not yet valid"))
    ));
    // A minute of clock skew is tolerated.
    assert!(
        desk.open(&grant(
            &bridge,
            common::ORIGIN,
            T0.plus(Duration::from_secs(30)),
            soon,
            9
        ))
        .is_ok()
    );

    // A nonce is accepted once.
    assert!(
        desk.open(&grant(&bridge, common::ORIGIN, T0, soon, 1))
            .is_ok()
    );
    assert!(matches!(
        desk.open(&grant(&bridge, common::ORIGIN, T0, soon, 1)),
        Err(EnrolError::GrantRefused("replayed"))
    ));
    assert!(matches!(
        desk.open(&grant(
            &bridge,
            common::ORIGIN,
            T0.plus(Duration::from_secs(1)),
            soon,
            1
        )),
        Err(EnrolError::GrantRefused("replayed"))
    ));

    // The payload type is checked before the payload is read.
    let payload = canonical_bytes_of(&tatarus_approval_verifier::EnrolmentGrant {
        person: tatarus_core::PersonId::parse("person:erin").unwrap(),
        user: None,
        origin: common::ORIGIN.to_owned(),
        issued_at: T0,
        expires_at: soon,
        nonce: b64url_encode(&[2; 16]),
        payment: false,
    })
    .unwrap();
    assert!(matches!(
        desk.open(&signed_grant(
            &bridge,
            "application/vnd.tatarusgate.approver-enrolment.v1+json",
            &payload
        )),
        Err(EnrolError::GrantRefused("payload type"))
    ));
    // The payload must be canonical JSON of the grant's exact shape.
    let spaced = String::from_utf8(payload.clone())
        .unwrap()
        .replace(',', ", ");
    assert!(matches!(
        desk.open(&signed_grant(
            &bridge,
            ENROLMENT_GRANT_PAYLOAD_TYPE,
            spaced.as_bytes()
        )),
        Err(EnrolError::GrantMalformed(_))
    ));
    let extra = String::from_utf8(payload.clone())
        .unwrap()
        .replacen('{', r#"{"admin":true,"#, 1);
    assert!(matches!(
        desk.open(&signed_grant(
            &bridge,
            ENROLMENT_GRANT_PAYLOAD_TYPE,
            extra.as_bytes()
        )),
        Err(EnrolError::GrantMalformed(_))
    ));
    let bad_person = String::from_utf8(payload)
        .unwrap()
        .replace("person:erin", "not a person");
    assert!(matches!(
        desk.open(&signed_grant(
            &bridge,
            ENROLMENT_GRANT_PAYLOAD_TYPE,
            bad_person.as_bytes()
        )),
        Err(EnrolError::GrantMalformed(_))
    ));
    // A nonce that is too short, and an envelope that is not one.
    let short = canonical_bytes_of(&EnrolmentGrant {
        person: tatarus_core::PersonId::parse("person:erin").unwrap(),
        user: None,
        origin: common::ORIGIN.to_owned(),
        issued_at: T0,
        expires_at: soon,
        nonce: b64url_encode(&common::nonce_of(3)[..8]),
        payment: false,
    })
    .unwrap();
    assert!(matches!(
        desk.open(&signed_grant(
            &bridge,
            ENROLMENT_GRANT_PAYLOAD_TYPE,
            &short
        )),
        Err(EnrolError::GrantMalformed("nonce"))
    ));
    assert!(matches!(
        desk.open(b"{"),
        Err(EnrolError::GrantMalformed(_))
    ));
    assert!(matches!(
        desk.open(&vec![b'{'; 20_000]),
        Err(EnrolError::GrantMalformed("envelope too large"))
    ));
    assert_eq!(desk.held(), 2);
}

#[test]
fn sessions_are_bounded_and_end_with_their_grant() {
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let limits = EnrolmentLimits {
        max_open_sessions: 2,
        ..EnrolmentLimits::default()
    };
    let desk = desk(None, &clock, &bridge, limits);
    let first = open(&desk, &clock, &bridge, "person:erin", 1).unwrap();
    let second = open(&desk, &clock, &bridge, "person:frank", 2).unwrap();
    assert!(matches!(
        open(&desk, &clock, &bridge, "person:grace", 3),
        Err(EnrolError::Full)
    ));
    assert_eq!(desk.held(), 2);
    desk.challenge(&first.session).unwrap();

    // Sessions expire with their grants, and an expired session takes no step.
    clock.advance(Duration::from_secs(601));
    assert_eq!(
        desk.status(&first.session).unwrap().state,
        EnrolmentState::Expired
    );
    assert!(matches!(
        desk.challenge(&second.session),
        Err(EnrolError::SessionClosed("expired"))
    ));
    assert_eq!(desk.page(&second.session).unwrap().expires_in_ms, 0);

    // The expired ones make room, and are then gone.
    let third = open(&desk, &clock, &bridge, "person:grace", 3).unwrap();
    assert_eq!(desk.held(), 1);
    assert!(matches!(
        desk.status(&first.session),
        Err(EnrolError::UnknownSession)
    ));
    assert_eq!(
        desk.status(&third.session).unwrap().state,
        EnrolmentState::Open
    );
    assert!(matches!(
        desk.status(&"A".repeat(43)),
        Err(EnrolError::UnknownSession)
    ));
    assert!(matches!(desk.page("nope"), Err(EnrolError::UnknownSession)));
}

#[test]
fn a_re_enrolment_names_the_credentials_it_replaces() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let desk = desk(Some(&world), &clock, &bridge, EnrolmentLimits::default());
    let key = authenticator();

    // Alice already holds two credentials; the document names both so that
    // the administrators revoke them when they sign the new one in
    // (`KEY-086`).
    let opened = open(&desk, &clock, &bridge, "person:alice", 1).unwrap();
    attest(&desk, &opened.session, &key, &CREDENTIAL_ID, |_| {}).unwrap();
    let document = desk.status(&opened.session).unwrap().document.unwrap();
    assert!(document.registry_checked);
    let replaced: BTreeSet<String> = document
        .replaces
        .iter()
        .map(|id| id.as_str().to_owned())
        .collect();
    let held: BTreeSet<String> = world
        .registry
        .approver_by_person(&tatarus_core::PersonId::parse("person:alice").unwrap())
        .unwrap()
        .credentials
        .iter()
        .map(|credential| credential.credential_id.as_str().to_owned())
        .collect();
    assert_eq!(held.len(), 2);
    assert_eq!(replaced, held);
    // The new record carries the new credential alone, and keeps Alice's
    // user handle out: the grant did not name one.
    assert_eq!(document.approver.credentials.len(), 1);
    assert_ne!(
        document.approver.credentials[0].credential_id.as_str(),
        world.credential_of("person:alice")
    );

    // A person the Registry does not know replaces nothing.
    let fresh = open(&desk, &clock, &bridge, "person:erin", 2).unwrap();
    attest(&desk, &fresh.session, &authenticator(), &[0x5e; 32], |_| {}).unwrap();
    let document = desk.status(&fresh.session).unwrap().document.unwrap();
    assert!(document.registry_checked);
    assert!(document.replaces.is_empty());
}

/// A credential for `person` in a Registry file: the identifier is the byte
/// `seed` sixteen times, as the test world writes them.
fn credential_of(seed: u8, key: &SigningKey) -> Credential {
    Credential {
        credential_id: CredentialId::parse(&b64url_encode(&[seed; 16])).unwrap(),
        public_key: key.public_key(),
        rp_id: RP_ID.to_owned(),
        enrolled_at: T0,
    }
}

fn replaced_by(document: &ApproverEnrolment) -> BTreeSet<String> {
    document
        .replaces
        .iter()
        .map(|id| id.as_str().to_owned())
        .collect()
}

#[test]
fn replaces_is_read_when_the_attestation_arrives_not_when_the_session_opened() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let desk = desk(Some(&world), &clock, &bridge, EnrolmentLimits::default());

    // The session opens while Alice holds two credentials. A Registry file
    // that gives her a third is loaded before she answers (`KEY-086`).
    let opened = open(&desk, &clock, &bridge, "person:alice", 1).unwrap();
    desk.challenge(&opened.session).unwrap();
    let third = authenticator();
    desk.replace_registry(world.registry_with(|file| {
        let alice = file
            .approvers
            .iter_mut()
            .find(|approver| approver.person.as_str() == "person:alice")
            .unwrap();
        alice.credentials.push(credential_of(0x0b, &third));
    }));
    attest(&desk, &opened.session, &authenticator(), &CREDENTIAL_ID, |_| {}).unwrap();

    // The document names all three, so that the signers drop all three.
    let document = desk.status(&opened.session).unwrap().document.unwrap();
    assert!(document.registry_checked);
    let mut held: BTreeSet<String> = [0x02_u8, 0x03]
        .iter()
        .map(|seed| b64url_encode(&[*seed; 16]))
        .collect();
    held.insert(b64url_encode(&[0x0b; 16]));
    assert_eq!(replaced_by(&document), held);
}

#[test]
fn a_registry_that_arrives_after_the_session_opened_is_still_consulted() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    // The desk starts without a Registry, as it does when no local desk
    // supplies one, and is given one before the approver answers.
    let desk = desk(None, &clock, &bridge, EnrolmentLimits::default());
    let opened = open(&desk, &clock, &bridge, "person:alice", 1).unwrap();
    desk.replace_registry(world.registry_with(|_| {}));
    attest(&desk, &opened.session, &authenticator(), &CREDENTIAL_ID, |_| {}).unwrap();

    let document = desk.status(&opened.session).unwrap().document.unwrap();
    assert!(document.registry_checked);
    assert_eq!(replaced_by(&document).len(), 2);
}

#[test]
fn a_person_spelled_differently_from_the_registry_is_refused() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let limits = EnrolmentLimits {
        max_refused_attestations: 2,
        ..EnrolmentLimits::default()
    };
    let desk = desk(Some(&world), &clock, &bridge, limits);

    // The Registry holds `person:alice`. A grant for `person:Alice` would be
    // a second approver that the exact-case lookup does not see, so the
    // document would claim to replace nothing, with the Registry checked.
    let opened = open(&desk, &clock, &bridge, "person:Alice", 1).unwrap();
    let refused = attest(&desk, &opened.session, &authenticator(), &CREDENTIAL_ID, |_| {});
    assert!(
        matches!(refused, Err(EnrolError::GrantRefused(_))),
        "{refused:?}"
    );
    let status = desk.status(&opened.session).unwrap();
    assert!(status.document.is_none());
    assert_ne!(status.state, EnrolmentState::Attested);
    // The refusal is counted like any other, so a grant that can never
    // succeed does not keep the approver pressing the button.
    assert!(matches!(
        attest(&desk, &opened.session, &authenticator(), &CREDENTIAL_ID, |_| {}),
        Err(EnrolError::Exhausted)
    ));

    // The exact spelling is the person the Registry holds, and enrols.
    let exact = open(&desk, &clock, &bridge, "person:alice", 2).unwrap();
    attest(&desk, &exact.session, &authenticator(), &[0x5e; 32], |_| {}).unwrap();
    let document = desk.status(&exact.session).unwrap().document.unwrap();
    assert_eq!(replaced_by(&document).len(), 2);
}

#[test]
fn a_credential_the_registry_already_holds_cannot_be_enrolled_again() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let limits = EnrolmentLimits {
        max_refused_attestations: 100,
        ..EnrolmentLimits::default()
    };
    let lenient = desk(Some(&world), &clock, &bridge, limits);
    let opened = open(&lenient, &clock, &bridge, "person:erin", 1).unwrap();
    let session = opened.session.as_str();
    let already = |outcome: Result<AttestationOutcome, EnrolError>| {
        assert!(
            matches!(
                outcome,
                Err(EnrolError::Attestation(AttestationError::AlreadyEnrolled))
            ),
            "{outcome:?}"
        );
    };

    // With attestation format `none` nothing proves the authenticator holds
    // the key, so Erin can write down what the Registry file shows. Bob's
    // identifier under a key of her own:
    already(attest(&lenient, session, &authenticator(), &[0x04; 16], |_| {}));
    // Bob's key under an identifier of her own, with and without the
    // self-attestation signature that proves possession of that key:
    already(attest(
        &lenient,
        session,
        &world.keys.bob,
        &CREDENTIAL_ID,
        |_| {},
    ));
    already(attest(
        &lenient,
        session,
        &world.keys.bob,
        &CREDENTIAL_ID,
        |options| options.format = "packed",
    ));
    // Her own credential, if she held one, would be refused as well: a
    // re-enrolment is a new key.
    let alice = open(&lenient, &clock, &bridge, "person:alice", 2).unwrap();
    already(attest(
        &lenient,
        &alice.session,
        &world.keys.alice_primary,
        &[0x02; 16],
        |_| {},
    ));
    assert!(lenient.status(session).unwrap().document.is_none());
    assert!(lenient.status(&alice.session).unwrap().document.is_none());

    // A credential of her own still enrols.
    let outcome = attest(&lenient, session, &authenticator(), &CREDENTIAL_ID, |_| {}).unwrap();
    assert_eq!(outcome.state, EnrolmentState::Attested);

    // The refusals are counted: a grant that keeps presenting enrolled
    // credentials is void after the limit.
    let limits = EnrolmentLimits {
        max_refused_attestations: 2,
        ..EnrolmentLimits::default()
    };
    let strict = desk(Some(&world), &clock, &bridge, limits);
    let opened = open(&strict, &clock, &bridge, "person:erin", 3).unwrap();
    already(attest(
        &strict,
        &opened.session,
        &authenticator(),
        &[0x04; 16],
        |_| {},
    ));
    assert!(matches!(
        attest(
            &strict,
            &opened.session,
            &authenticator(),
            &[0x04; 16],
            |_| {}
        ),
        Err(EnrolError::Exhausted)
    ));
}

#[test]
fn without_a_registry_there_is_nothing_to_collide_with() {
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let desk = desk(None, &clock, &bridge, EnrolmentLimits::default());
    let opened = open(&desk, &clock, &bridge, "person:erin", 1).unwrap();
    // The document says the Registry was not consulted, so the signers look
    // for existing credentials themselves.
    attest(&desk, &opened.session, &authenticator(), &[0x04; 16], |_| {}).unwrap();
    let document = desk.status(&opened.session).unwrap().document.unwrap();
    assert!(!document.registry_checked);
}

#[test]
fn an_answer_spends_its_challenge_even_when_it_is_refused() {
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let desk = desk(None, &clock, &bridge, EnrolmentLimits::default());
    let key = authenticator();
    let opened = open(&desk, &clock, &bridge, "person:erin", 1).unwrap();
    let session = opened.session.as_str();

    let challenge = desk.challenge(session).unwrap();
    let raw = b64url_decode_strict(&challenge.challenge).unwrap();
    let mut wrong = AttestationOptions::standard(&raw);
    wrong.origin = "https://evil.example";
    let wrong = build_es256_attestation(&rp(), &key, &CREDENTIAL_ID, &wrong);
    assert!(matches!(
        desk.attest(session, submission(&wrong, &CREDENTIAL_ID)),
        Err(EnrolError::Attestation(AttestationError::OriginMismatch))
    ));
    // No challenge is out any more.
    assert_eq!(desk.status(session).unwrap().state, EnrolmentState::Open);

    // The conforming answer to that same challenge is too late: a challenge
    // answers once, as the how-to says.
    let right = build_es256_attestation(
        &rp(),
        &key,
        &CREDENTIAL_ID,
        &AttestationOptions::standard(&raw),
    );
    assert!(matches!(
        desk.attest(session, submission(&right, &CREDENTIAL_ID)),
        Err(EnrolError::Attestation(AttestationError::NoChallenge))
    ));
    assert!(desk.status(session).unwrap().document.is_none());

    // The page asks again when the approver presses the button again, and a
    // fresh challenge answered rightly enrols.
    let outcome = attest(&desk, session, &key, &CREDENTIAL_ID, |_| {}).unwrap();
    assert_eq!(outcome.state, EnrolmentState::Attested);
}

#[test]
fn a_payment_grant_asks_the_page_for_a_payment_credential_and_a_plain_grant_does_not() {
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let desk = desk(None, &clock, &bridge, EnrolmentLimits::default());
    let now = clock.now();
    let soon = now.plus(TEN_MINUTES);

    let plain = open(&desk, &clock, &bridge, "person:erin", 1).unwrap();
    let paying = desk
        .open(&payment_enrolment_grant(
            &bridge,
            "person:frank",
            common::ORIGIN,
            now,
            soon,
            2,
        ))
        .unwrap();
    let plain_challenge = desk.challenge(&plain.session).unwrap();
    let paying_challenge = desk.challenge(&paying.session).unwrap();
    assert!(!plain_challenge.payment);
    assert!(paying_challenge.payment);
    // What the page reads: the member is there for a payment grant, and the
    // rest of the challenge is the same kind of document.
    let json = serde_json::to_value(&paying_challenge).unwrap();
    assert_eq!(json["payment"], true);
    assert_eq!(json["algorithms"], serde_json::json!([-7]));
    assert_eq!(
        serde_json::to_value(&plain_challenge).unwrap()["payment"],
        false
    );

    // The attestation is verified the same way for both: a conforming answer
    // enrols, and the document does not say which kind it was.
    let key = authenticator();
    attest(&desk, &plain.session, &key, &CREDENTIAL_ID, |_| {}).unwrap();
    attest(&desk, &paying.session, &authenticator(), &[0x5d; 32], |_| {}).unwrap();
    let plain_document = desk.status(&plain.session).unwrap().document.unwrap();
    let paying_document = desk.status(&paying.session).unwrap().document.unwrap();
    assert_eq!(plain_document.attestation_format, "none");
    assert_eq!(paying_document.attestation_format, "none");
    // A payment credential is checked against the same limits: a
    // backup-eligible one is refused for a payment grant too (`KEY-084`).
    let third = desk
        .open(&payment_enrolment_grant(
            &bridge,
            "person:grace",
            common::ORIGIN,
            now,
            soon,
            3,
        ))
        .unwrap();
    assert!(matches!(
        attest(&desk, &third.session, &authenticator(), &[0x5f; 32], |options| {
            options.flags = 0x4d;
        }),
        Err(EnrolError::Attestation(AttestationError::NotDeviceBound))
    ));
}

#[test]
fn the_payment_member_is_written_only_when_it_is_true_so_older_grants_stay_valid() {
    let clock = Arc::new(ManualClock::new(T0));
    let bridge = bridge();
    let desk = desk(None, &clock, &bridge, EnrolmentLimits::default());
    let grant = |payment| EnrolmentGrant {
        person: tatarus_core::PersonId::parse("person:erin").unwrap(),
        user: None,
        origin: common::ORIGIN.to_owned(),
        issued_at: T0,
        expires_at: T0.plus(TEN_MINUTES),
        nonce: b64url_encode(&common::nonce_of(7)),
        payment,
    };
    let plain = String::from_utf8(canonical_bytes_of(&grant(false)).unwrap()).unwrap();
    assert!(!plain.contains("payment"), "{plain}");
    let paying = String::from_utf8(canonical_bytes_of(&grant(true)).unwrap()).unwrap();
    assert!(paying.contains(r#""payment":true"#), "{paying}");

    // A grant as the bridge wrote it before the member existed still opens a
    // session, and it asks for no payment credential.
    let before = format!(
        r#"{{"expires_at":{},"issued_at":{},"nonce":"{}","origin":"{}","person":"person:erin"}}"#,
        T0.plus(TEN_MINUTES).as_millis(),
        T0.as_millis(),
        b64url_encode(&common::nonce_of(7)),
        common::ORIGIN
    );
    assert_eq!(before, plain);
    let opened = desk
        .open(&signed_grant(
            &bridge,
            ENROLMENT_GRANT_PAYLOAD_TYPE,
            before.as_bytes(),
        ))
        .unwrap();
    assert!(!desk.challenge(&opened.session).unwrap().payment);

    // A member that is not a boolean, or a member under another name, is
    // refused as the grant's shape always was.
    let wrong_type = paying.replace("true", "\"yes\"");
    assert!(matches!(
        desk.open(&signed_grant(
            &bridge,
            ENROLMENT_GRANT_PAYLOAD_TYPE,
            wrong_type.as_bytes()
        )),
        Err(EnrolError::GrantMalformed(_))
    ));
}

/// Serves `handler` behind mutual TLS as the `approval-desk` identity.
async fn serve_mtls<H, Fut>(
    transport: &Transport,
    handler: H,
) -> (
    Destination,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<tatarus_net::ShutdownReport>,
)
where
    H: Fn(Request<hyper::body::Incoming>, Arc<PeerIdentity>) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = http::Response<Full<Bytes>>> + Send + 'static,
{
    let tls = server_config(
        transport.source("approval-desk"),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([TrustDomain::parse(common::DOMAIN).unwrap()]),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let (listener, port) = loopback().await;
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(serve(
        listener,
        tls,
        ServerLimits::default(),
        handler,
        async {
            stopped.await.ok();
        },
    ));
    (
        Destination {
            address: Address::new("127.0.0.1", port).unwrap(),
            expected: ExpectedServer::Exact(transport.spiffe("approval-desk")),
        },
        stop,
        task,
    )
}

fn post_bytes(path: &str, body: Vec<u8>) -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn get(path: &str) -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::GET)
        .uri(path)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

async fn body_of(response: http::Response<hyper::body::Incoming>) -> Bytes {
    response.into_body().collect().await.unwrap().to_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_enrolment_callers_open_sessions_through_the_api() {
    let transport = Transport::new();
    let bridge = bridge();
    let desk = Arc::new(EnrolmentDesk::new(
        rp(),
        bridge.public_key(),
        transport.clock.clone(),
        EnrolmentLimits::default(),
    ));
    let api = Arc::new(EnrolmentApi::new(
        desk.clone(),
        BTreeSet::from([transport.spiffe("idp-bridge")]),
    ));
    let (destination, stop, task) = serve_mtls(&transport, move |request, peer| {
        let api = api.clone();
        async move { api.handle(request, &peer).await }
    })
    .await;
    let bridge_client = Client::new(transport.source("idp-bridge"));
    let verifier = Client::new(transport.source("approval-verifier"));
    let now = transport.clock.now();
    let grant = enrolment_grant(
        &bridge,
        "person:erin",
        common::ORIGIN,
        now,
        now.plus(TEN_MINUTES),
        4,
    );
    let timeout = Duration::from_secs(5);

    // The Verifier's own identity is not an enrolment caller.
    let refused = verifier
        .send(
            &destination,
            post_bytes("/v1/enrolments", grant.clone()),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(desk.held(), 0);

    let opened = bridge_client
        .send(
            &destination,
            post_bytes("/v1/enrolments", grant.clone()),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(opened.status(), StatusCode::CREATED);
    let opened: EnrolmentOpened = serde_json::from_slice(&body_of(opened).await).unwrap();
    assert_eq!(opened.person, "person:erin");
    assert_eq!(desk.held(), 1);

    // The grant was single use.
    let replayed = bridge_client
        .send(&destination, post_bytes("/v1/enrolments", grant), timeout)
        .await
        .unwrap();
    assert_eq!(replayed.status(), StatusCode::FORBIDDEN);

    let status = bridge_client
        .send(
            &destination,
            get(&format!("/v1/enrolments/{}", opened.session)),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(status.status(), StatusCode::OK);
    let status: EnrolmentStatus = serde_json::from_slice(&body_of(status).await).unwrap();
    assert_eq!(status.state, EnrolmentState::Open);
    assert!(status.document.is_none());

    let forbidden = verifier
        .send(
            &destination,
            get(&format!("/v1/enrolments/{}", opened.session)),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    let unknown = bridge_client
        .send(&destination, get("/v1/enrolments/not-a-session"), timeout)
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    let malformed = bridge_client
        .send(
            &destination,
            post_bytes("/v1/enrolments", b"{".to_vec()),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
    let elsewhere = bridge_client
        .send(
            &destination,
            get("/v1/tickets/apr-42424242-4242-4242-8242-424242424242"),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(elsewhere.status(), StatusCode::NOT_FOUND);

    // After the ceremony on the origin, the document is read here.
    let key = authenticator();
    attest(&desk, &opened.session, &key, &CREDENTIAL_ID, |_| {}).unwrap();
    let status = bridge_client
        .send(
            &destination,
            get(&format!("/v1/enrolments/{}", opened.session)),
            timeout,
        )
        .await
        .unwrap();
    let status: EnrolmentStatus = serde_json::from_slice(&body_of(status).await).unwrap();
    assert_eq!(status.state, EnrolmentState::Attested);
    let document = status.document.unwrap();
    assert_eq!(
        document.approver.credentials[0].public_key,
        key.public_key()
    );
    assert_eq!(
        status.document_sha256,
        Some(document_digest(&document).unwrap().to_prefixed())
    );

    stop.send(()).ok();
    task.await.unwrap();
}

/// A notifier that delivers everything.
struct Delivered;

impl Notifier for Delivered {
    fn notify(
        &self,
        _: &[tatarus_approval_verifier::Notice],
    ) -> tatarus_approval_verifier::BoxFuture<'_, Result<(), tatarus_approval_verifier::NotifyError>>
    {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_desk_api_serves_the_enrolment_routes_once_attached() {
    let world = TestWorld::new();
    let transport = Transport::new();
    let bridge = bridge();
    let enrolment = Arc::new(
        EnrolmentDesk::new(
            rp(),
            bridge.public_key(),
            transport.clock.clone(),
            EnrolmentLimits::default(),
        )
        .with_registry(world.registry_with(|_| {})),
    );
    let desk = Arc::new(LocalDesk::new(
        world.registry_with(|_| {}),
        rp(),
        Secret::new(&[7; 32]),
        transport.clock.clone(),
        DeskLimits::default(),
    ));
    let api = Arc::new(DeskApi::new(
        desk.clone(),
        Arc::new(Delivered),
        BTreeSet::from([transport.spiffe("engine")]),
        BTreeSet::from([transport.spiffe("approval-verifier")]),
    ));
    let enrolment_api = Arc::new(EnrolmentApi::new(
        enrolment.clone(),
        BTreeSet::from([transport.spiffe("idp-bridge")]),
    ));
    assert!(api.attach_enrolment(enrolment_api.clone()));
    assert!(!api.attach_enrolment(enrolment_api));
    assert!(api.enrolment().is_some());
    let served = api.clone();
    let (destination, stop, task) = serve_mtls(&transport, move |request, peer| {
        let api = served.clone();
        async move { api.handle(request, &peer).await }
    })
    .await;
    let timeout = Duration::from_secs(5);
    let now = transport.clock.now();
    let grant = enrolment_grant(
        &bridge,
        "person:alice",
        common::ORIGIN,
        now,
        now.plus(TEN_MINUTES),
        5,
    );

    // Intake and ceremony callers are not enrolment callers, and the other
    // way round.
    let engine = Client::new(transport.source("engine"));
    let refused = engine
        .send(
            &destination,
            post_bytes("/v1/enrolments", grant.clone()),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let idp = Client::new(transport.source("idp-bridge"));
    let intake = world.intake(
        common::TICKET_ID,
        vec![group_hold_wire(
            "finance::transfer_approval",
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );
    let refused = idp
        .send(
            &destination,
            post_bytes("/v1/tickets", serde_json::to_vec(&intake).unwrap()),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(desk.held(), 0);

    let opened = idp
        .send(&destination, post_bytes("/v1/enrolments", grant), timeout)
        .await
        .unwrap();
    assert_eq!(opened.status(), StatusCode::CREATED);
    let opened: EnrolmentOpened = serde_json::from_slice(&body_of(opened).await).unwrap();
    assert_eq!(enrolment.held(), 1);
    let status = idp
        .send(
            &destination,
            get(&format!("/v1/enrolments/{}", opened.session)),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(status.status(), StatusCode::OK);

    // The ticket routes still work for their own callers.
    let taken = engine
        .send(
            &destination,
            post_bytes("/v1/tickets", serde_json::to_vec(&intake).unwrap()),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(taken.status(), StatusCode::CREATED);

    stop.send(()).ok();
    task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identity_listed_to_enrol_is_served_in_no_other_role_on_the_desk_api() {
    let world = TestWorld::new();
    let transport = Transport::new();
    let bridge = bridge();
    let enrolment = Arc::new(EnrolmentDesk::new(
        rp(),
        bridge.public_key(),
        transport.clock.clone(),
        EnrolmentLimits::default(),
    ));
    let desk = Arc::new(LocalDesk::new(
        world.registry_with(|_| {}),
        rp(),
        Secret::new(&[7; 32]),
        transport.clock.clone(),
        DeskLimits::default(),
    ));
    // Two identities are listed in two roles each, as a mistake in the
    // configuration would list them. The API serves neither of them in
    // either role.
    let api = Arc::new(DeskApi::new(
        desk.clone(),
        Arc::new(Delivered),
        BTreeSet::from([transport.spiffe("engine"), transport.spiffe("intake-and-enrol")]),
        BTreeSet::from([
            transport.spiffe("approval-verifier"),
            transport.spiffe("ceremony-and-enrol"),
        ]),
    ));
    assert!(api.attach_enrolment(Arc::new(EnrolmentApi::new(
        enrolment.clone(),
        BTreeSet::from([
            transport.spiffe("idp-bridge"),
            transport.spiffe("intake-and-enrol"),
            transport.spiffe("ceremony-and-enrol"),
        ]),
    ))));
    let served = api.clone();
    let (destination, stop, task) = serve_mtls(&transport, move |request, peer| {
        let api = served.clone();
        async move { api.handle(request, &peer).await }
    })
    .await;
    let timeout = Duration::from_secs(5);
    let now = transport.clock.now();
    let grant = |number: u8| {
        enrolment_grant(
            &bridge,
            "person:alice",
            common::ORIGIN,
            now,
            now.plus(TEN_MINUTES),
            number,
        )
    };
    let intake = serde_json::to_vec(&world.intake(
        common::TICKET_ID,
        vec![group_hold_wire(
            "finance::transfer_approval",
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    ))
    .unwrap();

    // Listed to take in tickets and to enrol: neither is served.
    let intake_and_enrol = Client::new(transport.source("intake-and-enrol"));
    let refused = intake_and_enrol
        .send(&destination, post_bytes("/v1/enrolments", grant(6)), timeout)
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let refused = intake_and_enrol
        .send(&destination, post_bytes("/v1/tickets", intake.clone()), timeout)
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(enrolment.held(), 0);
    assert_eq!(desk.held(), 0);

    // The Engine, listed for intake alone, registers the ticket.
    let engine = Client::new(transport.source("engine"));
    let taken = engine
        .send(&destination, post_bytes("/v1/tickets", intake), timeout)
        .await
        .unwrap();
    assert_eq!(taken.status(), StatusCode::CREATED);

    // Listed to run the ceremony and to enrol: neither is served.
    let page = format!("/v1/tickets/{}/page", common::TICKET_ID);
    let ceremony_and_enrol = Client::new(transport.source("ceremony-and-enrol"));
    let refused = ceremony_and_enrol
        .send(&destination, get(&page), timeout)
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let refused = ceremony_and_enrol
        .send(&destination, post_bytes("/v1/enrolments", grant(7)), timeout)
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(enrolment.held(), 0);

    // The Verifier, listed for the ceremony alone, reads the page, and the
    // bridge, listed for enrolment alone, opens a session.
    let verifier = Client::new(transport.source("approval-verifier"));
    let served_page = verifier
        .send(&destination, get(&page), timeout)
        .await
        .unwrap();
    assert_eq!(served_page.status(), StatusCode::OK);
    let idp = Client::new(transport.source("idp-bridge"));
    let opened = idp
        .send(&destination, post_bytes("/v1/enrolments", grant(8)), timeout)
        .await
        .unwrap();
    assert_eq!(opened.status(), StatusCode::CREATED);
    assert_eq!(enrolment.held(), 1);

    stop.send(()).ok();
    task.await.unwrap();
}

