//! One negative test for every verification step of the WebAuthn assertion path (EM-03c,
//! the approval half of ledger T-023).
//!
//! `webauthn_and_der.rs` already refuses a wrong type, challenge, origin and framing, but it
//! submits the changed `clientDataJSON` under the signature of the original one, so a second
//! check (the signature) stands behind the one under test. An authenticator signs whatever
//! client data the browser hands it, a phishing origin included, so that is not the case that
//! matters. Here every refused assertion is otherwise valid and is signed by the registered key
//! over exactly the bytes submitted: the check under test is the only thing that refuses it.
//! Remove that check from `verify_assertion` and the assertion verifies, and the test fails.
#![cfg(test)]

mod common;

use tatarus_approval::webauthn::{
    MAX_AUTHENTICATOR_DATA_BYTES, MAX_CLIENT_DATA_BYTES, WEBAUTHN_CHALLENGE_DOMAIN,
};
use tatarus_approval::{
    AssertionError, AssertionResponse, Ceremony, ChallengeId, RelyingParty, VerifiedAssertion,
    derive_webauthn_challenge, encoded_webauthn_challenge, verify_assertion,
};
use tatarus_core::{PersonId, RuleId, Sha256Digest, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64url_encode, sha256};
use tatarus_registry::{ApproverEntry, Credential, CredentialId};

use crate::common::{ORIGIN, RP_ID, T0, TestWorld, fixed_es256_to_der};

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const ED: u8 = 0x80;
const UP_UV: u8 = UP | UV;

/// Alice, her first credential and its key, and one ceremony.
struct Fixture {
    world: TestWorld,
    challenge_id: ChallengeId,
    h: Sha256Digest,
    rule_id: RuleId,
}

impl Fixture {
    fn new() -> Self {
        Self {
            world: TestWorld::new(),
            challenge_id: ChallengeId::from_bytes([0x33; 32]),
            h: sha256(b"approved-wire-request"),
            rule_id: RuleId::parse("finance::wire_hold").unwrap(),
        }
    }

    fn rp(&self) -> &RelyingParty {
        &self.world.rp
    }

    fn alice(&self) -> &ApproverEntry {
        self.world
            .registry
            .approver_by_person(&PersonId::parse("person:alice").unwrap())
            .unwrap()
    }

    fn credential(&self) -> &Credential {
        &self.alice().credentials[0]
    }

    fn key(&self) -> &SigningKey {
        &self.world.keys.alice_primary
    }

    fn ceremony(&self) -> Ceremony<'_> {
        Ceremony {
            challenge_id: self.challenge_id,
            h: &self.h,
            rule_id: &self.rule_id,
        }
    }

    /// The challenge this ceremony expects in `clientDataJSON`.
    fn challenge(&self) -> String {
        encoded_webauthn_challenge(&self.challenge_id, &self.h)
    }

    /// `clientDataJSON` of a valid assertion, with `more` appended inside the object.
    fn client_data_with(&self, more: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}"{more}}}"#,
            self.challenge()
        )
        .into_bytes()
    }

    fn client_data(&self) -> Vec<u8> {
        self.client_data_with("")
    }

    /// `authenticatorData` of a valid assertion: `rpIdHash || flags || signCount || tail`.
    fn auth_data_with(&self, flags: u8, sign_count: u32, tail: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(self.rp().rp_id_hash());
        out.push(flags);
        out.extend_from_slice(&sign_count.to_be_bytes());
        out.extend_from_slice(tail);
        out
    }

    fn auth_data(&self) -> Vec<u8> {
        self.auth_data_with(UP_UV, 1, &[])
    }

    /// Verifies the response as Alice's, against a stored counter of `stored_sign_count`.
    fn verify(
        &self,
        stored_sign_count: u32,
        auth_data: &[u8],
        client_data: &[u8],
        signature: &[u8],
    ) -> Result<VerifiedAssertion, AssertionError> {
        verify_assertion(
            self.rp(),
            self.alice(),
            self.credential(),
            stored_sign_count,
            &self.ceremony(),
            &AssertionResponse {
                credential_id: self.credential().credential_id.as_str(),
                authenticator_data: auth_data,
                client_data_json: client_data,
                signature,
            },
        )
    }

    /// Signs exactly these bytes with Alice's key, as her authenticator would, and
    /// verifies the result. Whatever refuses it, it is not the signature.
    fn signed(
        &self,
        auth_data: &[u8],
        client_data: &[u8],
    ) -> Result<VerifiedAssertion, AssertionError> {
        let signature = sign_es256(self.key(), auth_data, client_data);
        self.verify(0, auth_data, client_data, &signature)
    }
}

/// The bytes a WebAuthn signature covers: `authenticatorData || SHA-256(clientDataJSON)`.
fn signed_bytes(auth_data: &[u8], client_data: &[u8]) -> Vec<u8> {
    let mut out = auth_data.to_vec();
    out.extend_from_slice(sha256(client_data).as_bytes());
    out
}

/// A minimal-DER ES256 assertion signature by `key`.
fn sign_es256(key: &SigningKey, auth_data: &[u8], client_data: &[u8]) -> Vec<u8> {
    fixed_es256_to_der(&key.sign(&signed_bytes(auth_data, client_data)).unwrap())
}

#[test]
fn a_valid_assertion_verifies_and_reports_exactly_what_was_checked() {
    let f = Fixture::new();
    let verified = f.signed(&f.auth_data(), &f.client_data()).unwrap();

    // Every field of the witness comes from the Registry entry and the server's ceremony.
    assert_eq!(verified.person(), &f.alice().person);
    assert_eq!(verified.user(), f.alice().user.as_ref());
    assert_eq!(verified.key_id(), &f.credential().public_key.key_id());
    assert_eq!(verified.credential_id(), &f.credential().credential_id);
    assert_eq!(verified.challenge_id(), f.challenge_id);
    assert_eq!(verified.h(), &f.h);
    assert_eq!(verified.rule_id(), &f.rule_id);
    assert_eq!(verified.sign_count(), 1);
    assert!(!verified.backed_up());

    // `backed_up` is the BS flag and nothing else: backup-eligible alone is not backed up.
    let eligible = f.auth_data_with(UP_UV | BE, 1, &[]);
    assert!(!f.signed(&eligible, &f.client_data()).unwrap().backed_up());
    let synced = f.auth_data_with(UP_UV | BE | BS, 1, &[]);
    assert!(f.signed(&synced, &f.client_data()).unwrap().backed_up());
}

#[test]
fn the_challenge_is_the_domain_separated_digest_of_the_challenge_id_and_h() {
    let f = Fixture::new();

    // Recomputed here from its definition, with nothing shared but SHA-256.
    let mut preimage = b"tatarusgate/webauthn-challenge/v1".to_vec();
    preimage.push(0x00);
    preimage.extend_from_slice(&[0x33; 32]);
    preimage.extend_from_slice(f.h.as_bytes());
    assert_eq!(preimage.len(), 98);
    let expected = sha256(&preimage);
    assert_eq!(derive_webauthn_challenge(&f.challenge_id, &f.h), expected);
    assert_eq!(
        WEBAUTHN_CHALLENGE_DOMAIN,
        b"tatarusgate/webauthn-challenge/v1"
    );

    // Known answer, computed outside this code base (Python `hashlib`).
    assert_eq!(
        hex::encode(expected.as_bytes()),
        "40c25220c6c26870aa5519493808862dea5bb1dc76403ef01b25c9f95deb7073"
    );
    assert_eq!(f.challenge(), "QMJSIMbCaHCqVRlJOAiGLepbsdx2QD7wGyXJ-V3rcHM");
    assert_eq!(f.challenge(), b64url_encode(expected.as_bytes()));

    // Both inputs reach the digest.
    let other_id = ChallengeId::from_bytes([0x34; 32]);
    let other_h = sha256(b"another-request");
    assert_ne!(derive_webauthn_challenge(&other_id, &f.h), expected);
    assert_ne!(
        derive_webauthn_challenge(&f.challenge_id, &other_h),
        expected
    );
}

#[test]
fn an_assertion_whose_rp_id_hash_is_not_this_relying_partys_is_refused() {
    // EM-03c: this is the check that had no test. `rpIdHash` is the authenticator's own
    // statement of which relying party it signed for. Without the check, an assertion made
    // for another site with the same key verifies here.
    let f = Fixture::new();
    let with_hash = |hash: &[u8; 32]| {
        let mut auth_data = f.auth_data();
        auth_data[..32].copy_from_slice(hash);
        f.signed(&auth_data, &f.client_data())
    };
    assert!(with_hash(f.rp().rp_id_hash()).is_ok());

    for other_rp_id in [
        "evil.example",
        // The registrable parent, and a sibling under it: both lawful RP IDs, neither ours.
        "eval.example",
        "other.eval.example",
        // Our RP ID in another spelling. The hash is over the exact configured bytes.
        "APPROVE.EVAL.EXAMPLE",
        "approve.eval.example.",
        "https://approve.eval.example",
        "",
    ] {
        assert_ne!(other_rp_id, RP_ID);
        assert_eq!(
            with_hash(sha256(other_rp_id.as_bytes()).as_bytes()),
            Err(AssertionError::RpIdHashMismatch),
            "rpIdHash of {other_rp_id:?}"
        );
    }

    // Every byte of the hash is compared: one flipped bit anywhere refuses it.
    for position in 0..32 {
        let mut hash = *f.rp().rp_id_hash();
        hash[position] ^= 0x01;
        assert_eq!(
            with_hash(&hash),
            Err(AssertionError::RpIdHashMismatch),
            "bit flipped in byte {position}"
        );
    }
    assert_eq!(with_hash(&[0; 32]), Err(AssertionError::RpIdHashMismatch));
}

#[test]
fn a_credential_enrolled_for_another_relying_party_is_refused() {
    // The existing test changes `rp_id` on a copy of Alice's credential, which also takes
    // the copy out of her entry, so the ownership check stands behind this one. Here the
    // approver really owns a credential that is scoped to another relying party.
    let f = Fixture::new();
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let credential_for = |rp_id: &str| Credential {
        credential_id: CredentialId::parse(&b64url_encode(&[0xc3; 16])).unwrap(),
        public_key: key.public_key(),
        rp_id: rp_id.to_owned(),
        enrolled_at: UnixMillis(T0.as_millis()),
    };
    let verify_with = |credential: &Credential| {
        let approver = ApproverEntry {
            person: PersonId::parse("person:erin").unwrap(),
            user: None,
            credentials: vec![credential.clone()],
            revoked: false,
        };
        let (auth_data, client_data) = (f.auth_data(), f.client_data());
        verify_assertion(
            f.rp(),
            &approver,
            credential,
            0,
            &f.ceremony(),
            &AssertionResponse {
                credential_id: credential.credential_id.as_str(),
                authenticator_data: &auth_data,
                client_data_json: &client_data,
                signature: &sign_es256(&key, &auth_data, &client_data),
            },
        )
    };

    assert!(verify_with(&credential_for(RP_ID)).is_ok());
    for other in [
        "other.eval.example",
        "eval.example",
        "APPROVE.eval.example",
        "",
    ] {
        assert_eq!(
            verify_with(&credential_for(other)),
            Err(AssertionError::CredentialRpIdMismatch),
            "credential scoped to {other:?}"
        );
    }
}

#[test]
fn a_presented_credential_id_must_be_the_registered_one_exactly() {
    let f = Fixture::new();
    let (auth_data, client_data) = (f.auth_data(), f.client_data());
    let signature = sign_es256(f.key(), &auth_data, &client_data);
    let registered = f.credential().credential_id.as_str();
    let bob = f
        .world
        .registry
        .approver_by_person(&PersonId::parse("person:bob").unwrap())
        .unwrap();

    let prefix = &registered[..registered.len() - 1];
    let longer = format!("{registered}A");
    let other_case = registered.to_ascii_lowercase();
    assert_ne!(other_case, registered);
    for presented in [
        "",
        prefix,
        longer.as_str(),
        other_case.as_str(),
        // A real credential ID of the same Registry, but not this credential's.
        bob.credentials[0].credential_id.as_str(),
        f.alice().credentials[1].credential_id.as_str(),
    ] {
        assert_eq!(
            verify_assertion(
                f.rp(),
                f.alice(),
                f.credential(),
                0,
                &f.ceremony(),
                &AssertionResponse {
                    credential_id: presented,
                    authenticator_data: &auth_data,
                    client_data_json: &client_data,
                    signature: &signature,
                },
            ),
            Err(AssertionError::UnknownCredential),
            "presented {presented:?}"
        );
    }
}

#[test]
fn client_data_outside_its_length_bounds_is_refused() {
    let f = Fixture::new();
    let auth_data = f.auth_data();
    let too_long_or_empty = AssertionError::ClientData("empty or exceeds 4096 bytes");

    assert_eq!(f.signed(&auth_data, b""), Err(too_long_or_empty.clone()));

    // A valid client data object padded with a member the verifier does not read.
    let padded_to = |len: usize| {
        let unpadded = f.client_data_with(r#","pad":"""#).len();
        let padded = f.client_data_with(&format!(r#","pad":"{}""#, "x".repeat(len - unpadded)));
        assert_eq!(padded.len(), len);
        padded
    };
    assert!(
        f.signed(&auth_data, &padded_to(MAX_CLIENT_DATA_BYTES))
            .is_ok()
    );
    assert_eq!(
        f.signed(&auth_data, &padded_to(MAX_CLIENT_DATA_BYTES + 1)),
        Err(too_long_or_empty.clone())
    );
    assert_eq!(
        f.signed(&auth_data, &padded_to(2 * MAX_CLIENT_DATA_BYTES)),
        Err(too_long_or_empty)
    );
}

#[test]
fn client_data_that_is_not_one_strict_json_object_is_refused() {
    let f = Fixture::new();
    let auth_data = f.auth_data();
    let valid = String::from_utf8(f.client_data()).unwrap();
    let challenge = f.challenge();

    let not_strict = AssertionError::ClientData("not strict JSON");
    let mut with_bom = vec![0xEF, 0xBB, 0xBF];
    with_bom.extend_from_slice(valid.as_bytes());
    let mut not_utf8 = f.client_data_with(r#","pad":"#);
    not_utf8.truncate(not_utf8.len() - 1);
    not_utf8.extend_from_slice(b"\"\xff\"}");
    // The object, then a second object: a lenient reader stops after the first.
    let twice = format!("{valid}{valid}");
    let trailing = format!("{valid} x");
    // Two challenges: a reader that keeps the first sees ours, one that keeps the last
    // sees the other. Strict JSON has neither reading.
    let two_challenges = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge}","challenge":"AAAA","origin":"{ORIGIN}"}}"#
    );
    let two_origins = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}","origin":"https://phish.example"}}"#
    );
    // Deeper and larger than any client data: over the parser limits of this step.
    let too_deep = String::from_utf8(f.client_data_with(r#","pad":[[[[[[[[1]]]]]]]]"#)).unwrap();
    let too_many =
        String::from_utf8(f.client_data_with(&format!(r#","pad":[{}1]"#, "1,".repeat(64))))
            .unwrap();
    for bad in [
        with_bom.as_slice(),
        not_utf8.as_slice(),
        twice.as_bytes(),
        trailing.as_bytes(),
        two_challenges.as_bytes(),
        two_origins.as_bytes(),
        too_deep.as_bytes(),
        too_many.as_bytes(),
        b"{",
        b"not json",
        b"{'type':'webauthn.get'}",
    ] {
        assert_eq!(
            f.signed(&auth_data, bad),
            Err(not_strict.clone()),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }

    // Strict JSON that is not an object has no members to check.
    let not_an_object = AssertionError::ClientData("root must be a JSON object");
    let in_an_array = format!("[{valid}]");
    for bad in [
        "[]",
        "null",
        "true",
        "1",
        r#""webauthn.get""#,
        in_an_array.as_str(),
    ] {
        assert_eq!(
            f.signed(&auth_data, bad.as_bytes()),
            Err(not_an_object.clone()),
            "{bad}"
        );
    }
}

#[test]
fn client_data_of_another_ceremony_type_is_refused() {
    let f = Fixture::new();
    let auth_data = f.auth_data();
    let challenge = f.challenge();
    let rest = format!(r#""challenge":"{challenge}","origin":"{ORIGIN}""#);

    for bad in [
        // A registration, or a payment, signed with the same key over our challenge.
        format!(r#"{{"type":"webauthn.create",{rest}}}"#),
        format!(r#"{{"type":"payment.get",{rest}}}"#),
        // Near spellings.
        format!(r#"{{"type":"WebAuthn.Get",{rest}}}"#),
        format!(r#"{{"type":"webauthn.get ",{rest}}}"#),
        format!(r#"{{"type":"",{rest}}}"#),
        // Not a string, and absent.
        format!(r#"{{"type":["webauthn.get"],{rest}}}"#),
        format!(r#"{{"type":null,{rest}}}"#),
        format!(r#"{{"type":1,{rest}}}"#),
        format!(r#"{{"Type":"webauthn.get",{rest}}}"#),
        format!(r#"{{{rest}}}"#),
    ] {
        assert_eq!(
            f.signed(&auth_data, bad.as_bytes()),
            Err(AssertionError::WrongCeremonyType),
            "{bad}"
        );
    }
}

#[test]
fn client_data_for_another_challenge_or_another_request_is_refused() {
    let f = Fixture::new();
    let auth_data = f.auth_data();
    let ours = f.challenge();
    let with_challenge = |member: &str| {
        let client_data = format!(r#"{{"type":"webauthn.get",{member}"origin":"{ORIGIN}"}}"#);
        f.signed(&auth_data, client_data.as_bytes())
    };
    assert!(with_challenge(&format!(r#""challenge":"{ours}","#)).is_ok());

    // A genuine signature over the challenge of another request (another `H`) under this
    // challenge ID, and over this request under another challenge ID: the replay and the
    // substitution the challenge exists to stop.
    let other_h = sha256(b"approved-wire-request-to-another-account");
    let other_id = ChallengeId::from_bytes([0x34; 32]);
    let for_other_request = encoded_webauthn_challenge(&f.challenge_id, &other_h);
    let for_other_challenge = encoded_webauthn_challenge(&other_id, &f.h);
    // The same inputs without the domain tag, the bare `H`, and the bare challenge ID.
    let mut untagged = f.challenge_id.as_bytes().to_vec();
    untagged.extend_from_slice(f.h.as_bytes());
    let untagged = b64url_encode(sha256(&untagged).as_bytes());
    let bare_h = b64url_encode(f.h.as_bytes());
    let bare_id = b64url_encode(f.challenge_id.as_bytes());
    // Our challenge in another encoding or with something around it.
    let padded = format!("{ours}=");
    let prefix = &ours[..ours.len() - 1];
    let doubled = format!("{ours}{ours}");
    let other_case = ours.to_ascii_lowercase();
    assert_ne!(other_case, ours);
    let standard_alphabet = ours.replace('-', "+").replace('_', "/");
    assert_ne!(standard_alphabet, ours);

    for bad in [
        for_other_request.as_str(),
        for_other_challenge.as_str(),
        untagged.as_str(),
        bare_h.as_str(),
        bare_id.as_str(),
        padded.as_str(),
        prefix,
        doubled.as_str(),
        other_case.as_str(),
        standard_alphabet.as_str(),
        "",
    ] {
        assert_eq!(
            with_challenge(&format!(r#""challenge":"{bad}","#)),
            Err(AssertionError::ChallengeMismatch),
            "challenge {bad:?}"
        );
    }

    // Not a string, and absent.
    for member in [
        format!(r#""challenge":["{ours}"],"#),
        format!(r#""challenge":{{"value":"{ours}"}},"#),
        r#""challenge":null,"#.to_owned(),
        r#""challenge":0,"#.to_owned(),
        format!(r#""Challenge":"{ours}","#),
        String::new(),
    ] {
        assert_eq!(
            with_challenge(&member),
            Err(AssertionError::ChallengeMismatch),
            "{member}"
        );
    }
}

#[test]
fn client_data_from_another_origin_is_refused() {
    // The authenticator signs the origin the browser reports. A signature made on a
    // phishing page is a genuine signature: only this comparison refuses it.
    let f = Fixture::new();
    let auth_data = f.auth_data();
    let challenge = f.challenge();
    let with_origin = |member: &str| {
        let client_data = format!(r#"{{"type":"webauthn.get","challenge":"{challenge}"{member}}}"#);
        f.signed(&auth_data, client_data.as_bytes())
    };
    assert!(with_origin(&format!(r#","origin":"{ORIGIN}""#)).is_ok());

    for bad in [
        "https://phish.example",
        // Our host inside another origin.
        "https://approve.eval.example.phish.example",
        "https://phish.example/approve.eval.example",
        "https://approve.eval.example@phish.example",
        // A sibling, a child and the parent of our host. The RP ID would match these.
        "https://evil.eval.example",
        "https://x.approve.eval.example",
        "https://eval.example",
        // Our host in another scheme, on another port, or spelled differently.
        "http://approve.eval.example",
        "https://approve.eval.example:8443",
        "https://approve.eval.example:443",
        "https://approve.eval.example/",
        "https://approve.eval.example.",
        "https://APPROVE.eval.example",
        "HTTPS://approve.eval.example",
        " https://approve.eval.example",
        "approve.eval.example",
        "android:apk-key-hash:approve.eval.example",
        "null",
        "",
    ] {
        assert_ne!(bad, ORIGIN);
        assert_eq!(
            with_origin(&format!(r#","origin":"{bad}""#)),
            Err(AssertionError::OriginMismatch),
            "origin {bad:?}"
        );
    }

    // Not a string, and absent.
    for member in [
        format!(r#","origin":["{ORIGIN}"]"#),
        r#","origin":null"#.to_owned(),
        r#","origin":true"#.to_owned(),
        format!(r#","Origin":"{ORIGIN}""#),
        String::new(),
    ] {
        assert_eq!(
            with_origin(&member),
            Err(AssertionError::OriginMismatch),
            "{member}"
        );
    }
}

#[test]
fn a_framed_or_cross_origin_assertion_is_refused_unless_the_flag_is_exactly_false() {
    let f = Fixture::new();
    let auth_data = f.auth_data();
    let with_member = |member: &str| f.signed(&auth_data, &f.client_data_with(member));

    // Absent, or the JSON literal `false`.
    assert!(with_member("").is_ok());
    assert!(with_member(r#","crossOrigin":false"#).is_ok());

    for member in [
        r#","crossOrigin":true"#,
        // Anything that is not the literal `false` is treated as cross-origin, including
        // the values a loose reader would take for false.
        r#","crossOrigin":"false""#,
        r#","crossOrigin":null"#,
        r#","crossOrigin":0"#,
        r#","crossOrigin":"""#,
        r#","crossOrigin":[]"#,
        r#","crossOrigin":{}"#,
        // `topOrigin` is only present when the page was framed, whatever it holds.
        r#","topOrigin":"https://evil.example""#,
        r#","topOrigin":"https://approve.eval.example""#,
        r#","topOrigin":null"#,
        r#","topOrigin":"""#,
        r#","crossOrigin":false,"topOrigin":"https://approve.eval.example""#,
    ] {
        assert_eq!(
            with_member(member),
            Err(AssertionError::CrossOriginFramed),
            "{member}"
        );
    }
}

#[test]
fn authenticator_data_outside_its_length_bounds_is_refused() {
    let f = Fixture::new();
    let client_data = f.client_data();
    let whole = f.auth_data();
    assert_eq!(whole.len(), 37);

    // Too short to hold the hash, the flags and the counter. The first 36 bytes of a
    // valid 37-byte value are all correct as far as they go.
    for len in [0, 1, 31, 32, 33, 34, 35, 36] {
        assert_eq!(
            f.signed(&whole[..len], &client_data),
            Err(AssertionError::AuthenticatorData("shorter than 37 bytes")),
            "{len} bytes"
        );
    }
    assert!(f.signed(&whole, &client_data).is_ok());

    // With the ED flag set, the bytes after the counter are extension data, so the
    // upper bound is the only thing that refuses a longer value.
    let with_extensions = |len: usize| {
        let mut extensions = vec![0xA0];
        extensions.resize(len - 37, 0x00);
        let auth_data = f.auth_data_with(UP_UV | ED, 1, &extensions);
        assert_eq!(auth_data.len(), len);
        f.signed(&auth_data, &client_data)
    };
    assert!(with_extensions(38).is_ok());
    assert!(with_extensions(MAX_AUTHENTICATOR_DATA_BYTES).is_ok());
    assert_eq!(
        with_extensions(MAX_AUTHENTICATOR_DATA_BYTES + 1),
        Err(AssertionError::AuthenticatorData("exceeds 4096 bytes"))
    );
}

#[test]
fn authenticator_data_flags_and_extension_bytes_must_agree() {
    let f = Fixture::new();
    let client_data = f.client_data();
    let with = |flags: u8, tail: &[u8]| f.signed(&f.auth_data_with(flags, 1, tail), &client_data);

    // Bytes after the counter with the ED flag clear. Nothing declares them, and a
    // verifier that ignored them would accept data it has not accounted for.
    let undeclared = AssertionError::AuthenticatorData("trailing bytes when ED flag is clear");
    assert_eq!(with(UP_UV, &[0x00]), Err(undeclared.clone()));
    assert_eq!(with(UP_UV, &[0xA0]), Err(undeclared.clone()));
    assert_eq!(
        with(UP_UV | BE | BS, &[0xA1, 0x61, 0x78, 0x01]),
        Err(undeclared)
    );

    // The ED flag with nothing after the counter.
    assert_eq!(
        with(UP_UV | ED, &[]),
        Err(AssertionError::AuthenticatorData(
            "ED flag set with empty extension payload"
        ))
    );
    // The two agree.
    assert!(with(UP_UV | ED, &[0xA0]).is_ok());

    // User presence and user verification are each required, whatever else is set.
    for others in [0x00, BE, BE | BS, ED] {
        let tail: &[u8] = if others & ED == 0 { &[] } else { &[0xA0] };
        assert_eq!(
            with(UV | others, tail),
            Err(AssertionError::UserNotPresent),
            "flags {others:#04x}"
        );
        assert_eq!(
            with(UP | others, tail),
            Err(AssertionError::UserNotVerified),
            "flags {others:#04x}"
        );
        assert!(with(UP_UV | others, tail).is_ok(), "flags {others:#04x}");
    }
    assert_eq!(with(0x00, &[]), Err(AssertionError::UserNotPresent));

    // Backed up but not backup-eligible cannot be true of a real credential.
    assert_eq!(
        with(UP_UV | BS, &[]),
        Err(AssertionError::AuthenticatorData(
            "BS flag set while BE flag is clear"
        ))
    );
    // Attested credential data belongs to a registration, never to an assertion.
    assert_eq!(
        with(UP_UV | 0x40, &[]),
        Err(AssertionError::AuthenticatorData(
            "AT attested credential data forbidden in webauthn.get assertion"
        ))
    );
}

#[test]
fn a_signature_counter_that_does_not_advance_is_refused() {
    let f = Fixture::new();
    let client_data = f.client_data();
    let with_counts = |stored: u32, presented: u32| {
        let auth_data = f.auth_data_with(UP_UV, presented, &[]);
        let signature = sign_es256(f.key(), &auth_data, &client_data);
        f.verify(stored, &auth_data, &client_data, &signature)
    };

    // Lower than stored, equal to stored, and back to zero: each is a genuine signature
    // from a key whose counter went backwards.
    for (stored, presented) in [
        (5, 3),
        (5, 4),
        (5, 5),
        (5, 0),
        (1, 0),
        (u32::MAX, u32::MAX),
        (u32::MAX, 0),
        (0x0000_0100, 0x0000_00FF),
        // The counter is big-endian: read the other way round, 0x0100_0000 is 1 and
        // would look lower than 2.
        (0x0200_0000, 0x0000_0003),
    ] {
        assert_eq!(
            with_counts(stored, presented),
            Err(AssertionError::ClonedAuthenticator),
            "stored {stored}, presented {presented}"
        );
    }

    // Advancing, by one or by many, and the authenticator that keeps no counter.
    for (stored, presented) in [
        (5, 6),
        (5, 1_000),
        (0, 1),
        (0, 0),
        (u32::MAX - 1, u32::MAX),
        (0x0000_0002, 0x0100_0000),
    ] {
        let verified = with_counts(stored, presented).unwrap();
        assert_eq!(verified.sign_count(), presented);
    }
}

#[test]
fn a_signature_that_does_not_cover_exactly_the_submitted_bytes_is_refused() {
    let f = Fixture::new();
    let (auth_data, client_data) = (f.auth_data(), f.client_data());
    let signature = sign_es256(f.key(), &auth_data, &client_data);
    assert!(f.verify(0, &auth_data, &client_data, &signature).is_ok());
    let invalid = Err(AssertionError::InvalidSignature);

    // Authenticator data changed after signing, in a way every other check accepts:
    // a higher counter, and the backup flags.
    let higher_count = f.auth_data_with(UP_UV, 2, &[]);
    assert_eq!(
        f.verify(0, &higher_count, &client_data, &signature),
        invalid
    );
    let other_flags = f.auth_data_with(UP_UV | BE | BS, 1, &[]);
    assert_eq!(f.verify(0, &other_flags, &client_data, &signature), invalid);

    // Client data changed after signing, in ways every other check accepts: an unread
    // member, a space, and the members in another order.
    let extra_member = f.client_data_with(r#","pad":1"#);
    assert_eq!(f.verify(0, &auth_data, &extra_member, &signature), invalid);
    let mut spaced = client_data.clone();
    spaced.push(b' ');
    assert_eq!(f.verify(0, &auth_data, &spaced, &signature), invalid);
    let reordered = format!(
        r#"{{"origin":"{ORIGIN}","challenge":"{}","type":"webauthn.get"}}"#,
        f.challenge()
    );
    assert_eq!(
        f.verify(0, &auth_data, reordered.as_bytes(), &signature),
        invalid
    );
    assert!(f.signed(&auth_data, reordered.as_bytes()).is_ok());

    // The signature itself changed: one bit in `r`, one in `s`, and no signature at all.
    for position in [5, signature.len() - 1] {
        let mut flipped = signature.clone();
        flipped[position] ^= 0x01;
        assert_eq!(f.verify(0, &auth_data, &client_data, &flipped), invalid);
    }
    assert_eq!(f.verify(0, &auth_data, &client_data, &[]), invalid);

    // A genuine signature by the right key over the wrong construction of the same bytes:
    // the client data unhashed, the two parts in the other order, and each part alone.
    let key = f.key();
    let mut unhashed = auth_data.clone();
    unhashed.extend_from_slice(&client_data);
    let mut swapped = sha256(&client_data).as_bytes().to_vec();
    swapped.extend_from_slice(&auth_data);
    for wrong_message in [
        unhashed.as_slice(),
        swapped.as_slice(),
        auth_data.as_slice(),
        sha256(&client_data).as_bytes().as_slice(),
    ] {
        let over_wrong_bytes = fixed_es256_to_der(&key.sign(wrong_message).unwrap());
        assert_eq!(
            f.verify(0, &auth_data, &client_data, &over_wrong_bytes),
            invalid
        );
    }

    // A genuine signature over the right bytes by another registered key: Alice's own
    // second credential, and Bob's.
    for other_key in [&f.world.keys.alice_secondary, &f.world.keys.bob] {
        let by_other_key = sign_es256(other_key, &auth_data, &client_data);
        assert_eq!(
            f.verify(0, &auth_data, &client_data, &by_other_key),
            invalid
        );
    }
}

#[test]
fn an_es256_signature_in_any_encoding_but_minimal_der_is_refused() {
    // Each of these carries the right `r` and `s`: only the encoding is wrong.
    let f = Fixture::new();
    let (auth_data, client_data) = (f.auth_data(), f.client_data());
    let fixed = f
        .key()
        .sign(&signed_bytes(&auth_data, &client_data))
        .unwrap();
    let der = fixed_es256_to_der(&fixed);
    assert!(f.verify(0, &auth_data, &client_data, &der).is_ok());
    let invalid = Err(AssertionError::InvalidSignature);

    // The fixed-width `r || s` form, which is what an Ed25519 credential would present.
    assert_eq!(f.verify(0, &auth_data, &client_data, &fixed), invalid);
    // A byte after the SEQUENCE.
    let mut trailing = der.clone();
    trailing.push(0x00);
    assert_eq!(f.verify(0, &auth_data, &client_data, &trailing), invalid);
    // The SEQUENCE length in BER long form.
    let mut long_form = vec![0x30, 0x81, der[1]];
    long_form.extend_from_slice(&der[2..]);
    assert_eq!(f.verify(0, &auth_data, &client_data, &long_form), invalid);
    // `r` with one more leading zero byte than DER allows, lengths adjusted. The first
    // content byte of `r` is below 0x80 in minimal DER (a value byte, or the one zero a
    // high first byte requires), so a zero in front of it is always redundant.
    assert!(der[4] < 0x80);
    let mut padded_r = vec![0x30, der[1] + 1, 0x02, der[3] + 1, 0x00];
    padded_r.extend_from_slice(&der[4..]);
    assert_eq!(f.verify(0, &auth_data, &client_data, &padded_r), invalid);
    // The last byte cut off.
    assert_eq!(
        f.verify(0, &auth_data, &client_data, &der[..der.len() - 1]),
        invalid
    );
}

#[test]
fn an_ed25519_credential_is_held_to_the_same_checks() {
    let f = Fixture::new();
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let credential = Credential {
        credential_id: CredentialId::parse(&b64url_encode(&[0xed; 16])).unwrap(),
        public_key: key.public_key(),
        rp_id: RP_ID.to_owned(),
        enrolled_at: UnixMillis(T0.as_millis()),
    };
    let approver = ApproverEntry {
        person: PersonId::parse("person:ed-tester").unwrap(),
        user: None,
        credentials: vec![credential.clone()],
        revoked: false,
    };
    let verify = |auth_data: &[u8], client_data: &[u8], signature: &[u8]| {
        verify_assertion(
            f.rp(),
            &approver,
            &credential,
            0,
            &f.ceremony(),
            &AssertionResponse {
                credential_id: credential.credential_id.as_str(),
                authenticator_data: auth_data,
                client_data_json: client_data,
                signature,
            },
        )
    };
    let (auth_data, client_data) = (f.auth_data(), f.client_data());
    let signature = key.sign(&signed_bytes(&auth_data, &client_data)).unwrap();
    assert_eq!(signature.len(), 64);
    let verified = verify(&auth_data, &client_data, &signature).unwrap();
    assert_eq!(verified.key_id(), &credential.public_key.key_id());
    let invalid = Err(AssertionError::InvalidSignature);

    // A changed signature, a short one, none, and one by another Ed25519 key.
    let mut flipped = signature.clone();
    flipped[0] ^= 0x01;
    assert_eq!(verify(&auth_data, &client_data, &flipped), invalid);
    assert_eq!(verify(&auth_data, &client_data, &signature[..63]), invalid);
    assert_eq!(verify(&auth_data, &client_data, &[]), invalid);
    let other = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let by_other = other.sign(&signed_bytes(&auth_data, &client_data)).unwrap();
    assert_eq!(verify(&auth_data, &client_data, &by_other), invalid);

    // Signed bytes changed after signing.
    let higher_count = f.auth_data_with(UP_UV, 2, &[]);
    assert_eq!(verify(&higher_count, &client_data, &signature), invalid);

    // The algorithm is the registered key's, never the response's: an ES256 signature in
    // DER by Alice's key, and the same Ed25519 signature wrapped as DER, are not accepted
    // for this credential, and this credential's signature is not accepted for Alice's.
    let es256 = sign_es256(f.key(), &auth_data, &client_data);
    assert_eq!(verify(&auth_data, &client_data, &es256), invalid);
    assert_eq!(
        verify(&auth_data, &client_data, &fixed_es256_to_der(&signature)),
        invalid
    );
    assert_eq!(f.verify(0, &auth_data, &client_data, &signature), invalid);
    assert_eq!(
        f.verify(0, &auth_data, &client_data, &fixed_es256_to_der(&signature)),
        invalid
    );

    // The checks before the signature apply to this credential as to any other.
    let sign = |auth_data: &[u8], client_data: &[u8]| {
        let signature = key.sign(&signed_bytes(auth_data, client_data)).unwrap();
        verify(auth_data, client_data, &signature)
    };
    let mut other_rp = f.auth_data();
    other_rp[..32].copy_from_slice(sha256(b"evil.example").as_bytes());
    assert_eq!(
        sign(&other_rp, &client_data),
        Err(AssertionError::RpIdHashMismatch)
    );
    assert_eq!(
        sign(&f.auth_data_with(UP, 1, &[]), &client_data),
        Err(AssertionError::UserNotVerified)
    );
    assert_eq!(
        sign(&auth_data, &f.client_data_with(r#","crossOrigin":true"#)),
        Err(AssertionError::CrossOriginFramed)
    );
}

#[test]
fn a_revoked_approver_and_a_credential_of_another_approver_are_refused() {
    let f = Fixture::new();
    let (auth_data, client_data) = (f.auth_data(), f.client_data());

    // Revoked, with a genuine signature by the revoked person's own enrolled key.
    let dave = f
        .world
        .registry
        .approver_by_person(&PersonId::parse("person:revoked-dave").unwrap())
        .unwrap();
    let verify_as = |approver: &ApproverEntry, credential: &Credential, key: &SigningKey| {
        verify_assertion(
            f.rp(),
            approver,
            credential,
            0,
            &f.ceremony(),
            &AssertionResponse {
                credential_id: credential.credential_id.as_str(),
                authenticator_data: &auth_data,
                client_data_json: &client_data,
                signature: &sign_es256(key, &auth_data, &client_data),
            },
        )
    };
    assert_eq!(
        verify_as(dave, &dave.credentials[0], &f.world.keys.revoked_dave),
        Err(AssertionError::ApproverRevoked)
    );
    // The same entry, not revoked, verifies: the flag is the only thing that refused it.
    let mut reinstated = dave.clone();
    reinstated.revoked = false;
    assert!(
        verify_as(
            &reinstated,
            &dave.credentials[0],
            &f.world.keys.revoked_dave
        )
        .is_ok()
    );

    // Bob's credential and Bob's genuine signature, presented as Alice's approval.
    let bob = f
        .world
        .registry
        .approver_by_person(&PersonId::parse("person:bob").unwrap())
        .unwrap();
    assert!(verify_as(bob, &bob.credentials[0], &f.world.keys.bob).is_ok());
    assert_eq!(
        verify_as(f.alice(), &bob.credentials[0], &f.world.keys.bob),
        Err(AssertionError::UnknownCredential)
    );
    // A credential with Alice's credential ID and relying party but another key is not
    // hers either: ownership is of the whole enrolled credential.
    let mut swapped_key = f.credential().clone();
    swapped_key.public_key = f.world.keys.bob.public_key();
    assert_eq!(
        verify_as(f.alice(), &swapped_key, &f.world.keys.bob),
        Err(AssertionError::UnknownCredential)
    );
}
