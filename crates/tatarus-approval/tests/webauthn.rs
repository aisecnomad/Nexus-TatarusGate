//! WebAuthn assertions, checked against a software authenticator.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tatarus_approval::webauthn::{
    ApproverKey, AssertionError, AssertionResponse, Ceremony, MAX_AUTHENTICATOR_DATA_BYTES,
    MAX_CLIENT_DATA_BYTES, RegisteredCredential, RelyingParty, Verified, der_signature_to_fixed,
    encoded_challenge, verify_assertion, webauthn_challenge,
};
use tatarus_approval::{
    ActionClass, ApprovalSubject, ApproverSpec, ApproverStanding, EntryCodeKey, HoldingRule,
    PrincipalKind, Ticket, TicketSpec, TicketState,
};
use tatarus_canon::{Limits, parse};
use tatarus_crypto::{Ed25519Signer, Es256Signer, MasterKey, Sha256Digest, sha256};

const RP_ID: &str = "approve.tatarus.example";
const ORIGIN: &str = "https://approve.tatarus.example";

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

fn rp() -> RelyingParty {
    RelyingParty::new(RP_ID, ORIGIN).unwrap()
}

enum Key {
    Es256(Es256Signer),
    Ed25519(Ed25519Signer),
}

impl Key {
    fn es256() -> Self {
        Self::Es256(Es256Signer::generate().unwrap())
    }

    fn ed25519() -> Self {
        Self::Ed25519(Ed25519Signer::generate().unwrap())
    }

    fn public(&self) -> ApproverKey {
        match self {
            Self::Es256(k) => ApproverKey::Es256(k.public_key().unwrap()),
            Self::Ed25519(k) => ApproverKey::Ed25519(k.public_key()),
        }
    }

    /// What an authenticator returns: DER for ES256, 64 bytes for Ed25519.
    fn sign(&self, auth: &[u8], client: &[u8]) -> Vec<u8> {
        let message = [auth, &sha256(client).0].concat();
        match self {
            Self::Es256(k) => fixed_to_der(&k.sign(&message).unwrap()),
            Self::Ed25519(k) => k.sign(&message).to_vec(),
        }
    }
}

/// Minimal DER for an ECDSA signature given as r‖s.
fn fixed_to_der(fixed: &[u8]) -> Vec<u8> {
    fn integer(mut x: &[u8]) -> Vec<u8> {
        while x.len() > 1 && x[0] == 0 {
            x = &x[1..];
        }
        let sign = if x[0] & 0x80 == 0 { &[][..] } else { &[0][..] };
        let len = u8::try_from(x.len() + sign.len()).unwrap();
        [&[0x02, len][..], sign, x].concat()
    }
    assert_eq!(fixed.len(), 64);
    let (r, s) = fixed.split_at(32);
    let body = [integer(r), integer(s)].concat();
    [&[0x30, u8::try_from(body.len()).unwrap()][..], &body].concat()
}

/// DER with the integers' content bytes exactly as given.
fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    let int = |x: &[u8]| [&[0x02, u8::try_from(x.len()).unwrap()][..], x].concat();
    let body = [int(r), int(s)].concat();
    [&[0x30, u8::try_from(body.len()).unwrap()][..], &body].concat()
}

fn client_data(challenge: &str, origin: &str, extra: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{origin}","crossOrigin":false{extra}}}"#
    )
    .into_bytes()
}

fn auth_data(rp_id: &str, flags: u8, counter: u32, extensions: &[u8]) -> Vec<u8> {
    [
        &sha256(rp_id.as_bytes()).0[..],
        &[flags],
        &counter.to_be_bytes(),
        extensions,
    ]
    .concat()
}

/// One assertion and what it is checked against. A negative test changes one
/// input and, unless it is about tampering, has the authenticator sign
/// again, so that only the check under test can refuse it.
struct Case {
    key: Key,
    credential: RegisteredCredential,
    /// The `rawId` the page presents.
    presented_id: Vec<u8>,
    challenge_id: [u8; 32],
    h: Sha256Digest,
    client: Vec<u8>,
    auth: Vec<u8>,
    signature: Vec<u8>,
}

impl Case {
    fn new(key: Key) -> Self {
        let credential = RegisteredCredential {
            approver: "usr_dba1".to_owned(),
            kind: PrincipalKind::Human,
            credential_id: b"credential-1".to_vec(),
            key: key.public(),
            sign_count: 0,
        };
        let mut case = Self {
            key,
            presented_id: credential.credential_id.clone(),
            credential,
            challenge_id: [9; 32],
            h: sha256(b"the request"),
            client: Vec::new(),
            auth: auth_data(RP_ID, UP | UV, 1, &[]),
            signature: Vec::new(),
        };
        case.client = client_data(&case.challenge(), ORIGIN, "");
        case.sign();
        case
    }

    fn es256() -> Self {
        Self::new(Key::es256())
    }

    fn ed25519() -> Self {
        Self::new(Key::ed25519())
    }

    fn challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(webauthn_challenge(&self.challenge_id, &self.h))
    }

    fn sign(&mut self) {
        self.signature = self.key.sign(&self.auth, &self.client);
    }

    /// The authenticator signs these client data.
    fn with_client(mut self, client: impl Into<Vec<u8>>) -> Self {
        self.client = client.into();
        self.sign();
        self
    }

    /// The authenticator signs these authenticator data.
    fn with_auth(mut self, auth: Vec<u8>) -> Self {
        self.auth = auth;
        self.sign();
        self
    }

    fn response(&self) -> AssertionResponse<'_> {
        AssertionResponse {
            credential_id: &self.presented_id,
            client_data_json: &self.client,
            authenticator_data: &self.auth,
            signature: &self.signature,
        }
    }

    fn verify_for(
        &self,
        challenge_id: [u8; 32],
        h: &Sha256Digest,
    ) -> Result<Verified, AssertionError> {
        let ceremony = Ceremony {
            challenge_id,
            h,
            rule_id: "dba::write",
            entry_code: None,
        };
        verify_assertion(&rp(), &self.credential, &ceremony, &self.response())
    }

    fn verify(&self) -> Result<Verified, AssertionError> {
        self.verify_for(self.challenge_id, &self.h)
    }
}

fn makers() -> [fn() -> Case; 2] {
    [Case::es256, Case::ed25519]
}

#[test]
fn an_es256_and_an_ed25519_assertion_verify() {
    for make in makers() {
        let case = make();
        let v = case.verify().unwrap();
        assert_eq!(*v.assertion.challenge_id(), case.challenge_id);
        assert_eq!(*v.assertion.h(), case.h);
        assert_eq!(v.assertion.approver(), "usr_dba1");
        assert_eq!(v.assertion.approver_kind(), PrincipalKind::Human);
        assert_eq!(v.assertion.rule_id(), "dba::write");
        assert_eq!(v.assertion.entry_code(), None);
        assert_eq!(v.sign_count, 1);
        assert!(!v.backed_up);
    }
}

#[test]
fn the_identity_comes_from_the_registry_and_the_rest_from_the_ceremony() {
    let mut case = Case::es256();
    case.credential.approver = "svc_batch".to_owned();
    case.credential.kind = PrincipalKind::Workload;
    let ceremony = Ceremony {
        challenge_id: case.challenge_id,
        h: &case.h,
        rule_id: "fin::over-limit",
        entry_code: Some("K7Q2M9XD"),
    };
    let v = verify_assertion(&rp(), &case.credential, &ceremony, &case.response()).unwrap();
    // The ticket refuses a workload; this function only reports it.
    assert_eq!(v.assertion.approver(), "svc_batch");
    assert_eq!(v.assertion.approver_kind(), PrincipalKind::Workload);
    assert_eq!(v.assertion.rule_id(), "fin::over-limit");
    assert_eq!(v.assertion.entry_code(), Some("K7Q2M9XD"));
}

#[test]
fn the_challenge_is_derived_from_the_challenge_id_and_h() {
    let h = sha256(b"the request");
    assert_eq!(
        URL_SAFE_NO_PAD.encode(webauthn_challenge(&[9; 32], &h)),
        "oGpBKcp8zU5k1NVbai9VzbTjCyQGYSha7oc5edciM48"
    );
    assert_eq!(
        encoded_challenge(&[9; 32], &h),
        "oGpBKcp8zU5k1NVbai9VzbTjCyQGYSha7oc5edciM48"
    );
    let base = webauthn_challenge(&[9; 32], &h);
    assert_ne!(base, webauthn_challenge(&[8; 32], &h));
    assert_ne!(
        base,
        webauthn_challenge(&[9; 32], &sha256(b"another request"))
    );
}

#[test]
fn an_assertion_answers_one_challenge_for_one_request() {
    for make in makers() {
        let case = make();
        // The same assertion, presented for another request or challenge.
        let other_h = sha256(b"another request");
        assert_eq!(
            case.verify_for(case.challenge_id, &other_h),
            Err(AssertionError::Challenge)
        );
        assert_eq!(
            case.verify_for([8; 32], &case.h),
            Err(AssertionError::Challenge)
        );
        // A page that had the authenticator sign another request's challenge.
        let other = URL_SAFE_NO_PAD.encode(webauthn_challenge(&case.challenge_id, &other_h));
        let case = case.with_client(client_data(&other, ORIGIN, ""));
        assert_eq!(case.verify(), Err(AssertionError::Challenge));
    }
}

#[test]
fn the_challenge_is_unpadded_base64url_of_the_derived_bytes() {
    let case = Case::es256();
    let derived = webauthn_challenge(&case.challenge_id, &case.h);
    for challenge in [
        format!("{}=", case.challenge()),
        base64::engine::general_purpose::STANDARD.encode(derived),
        URL_SAFE_NO_PAD.encode(case.challenge_id),
        URL_SAFE_NO_PAD.encode(case.h.0),
        String::new(),
    ] {
        let client = client_data(&challenge, ORIGIN, "");
        assert_eq!(
            Case::es256().with_client(client).verify(),
            Err(AssertionError::Challenge),
            "{challenge}"
        );
    }
    let ch = case.challenge();
    let not_a_string =
        format!(r#"{{"type":"webauthn.get","challenge":["{ch}"],"origin":"{ORIGIN}"}}"#);
    assert_eq!(
        Case::es256().with_client(not_a_string).verify(),
        Err(AssertionError::Challenge)
    );
}

#[test]
fn only_a_webauthn_get_counts() {
    let case = Case::es256();
    let ch = case.challenge();
    for kind in [
        "webauthn.create",
        "payment.get",
        "WEBAUTHN.GET",
        "webauthn.get ",
        "",
    ] {
        let client = format!(r#"{{"type":"{kind}","challenge":"{ch}","origin":"{ORIGIN}"}}"#);
        assert_eq!(
            Case::es256().with_client(client).verify(),
            Err(AssertionError::Type),
            "{kind}"
        );
    }
    let missing = format!(r#"{{"challenge":"{ch}","origin":"{ORIGIN}"}}"#);
    assert_eq!(
        Case::es256().with_client(missing).verify(),
        Err(AssertionError::Type)
    );
    let not_a_string = format!(r#"{{"type":1,"challenge":"{ch}","origin":"{ORIGIN}"}}"#);
    assert_eq!(
        Case::es256().with_client(not_a_string).verify(),
        Err(AssertionError::Type)
    );
}

#[test]
fn an_assertion_made_on_another_origin_is_refused() {
    let ch = Case::es256().challenge();
    for origin in [
        "https://evil.example",
        "https://tatarus.example",
        "https://evil.tatarus.example",
        "https://approve.tatarus.example.evil.example",
        "http://approve.tatarus.example",
        "https://approve.tatarus.example:8443",
        "https://approve.tatarus.example:443",
        "https://approve.tatarus.example/",
        "https://APPROVE.tatarus.example",
        "android:apk-key-hash:AAAA",
        "",
    ] {
        let client = client_data(&ch, origin, "");
        assert_eq!(
            Case::es256().with_client(client).verify(),
            Err(AssertionError::Origin),
            "{origin}"
        );
    }
    let missing = format!(r#"{{"type":"webauthn.get","challenge":"{ch}"}}"#);
    assert_eq!(
        Case::es256().with_client(missing).verify(),
        Err(AssertionError::Origin)
    );
}

#[test]
fn an_assertion_made_in_a_frame_inside_another_origin_is_refused() {
    let ch = Case::es256().challenge();
    let with = |members: &str| {
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"{ORIGIN}"{members}}}"#)
    };
    for members in [
        r#","crossOrigin":true"#,
        r#","crossOrigin":"false""#,
        r#","crossOrigin":null"#,
        r#","crossOrigin":0"#,
        r#","crossOrigin":false,"topOrigin":"https://evil.example""#,
        r#","crossOrigin":false,"topOrigin":"https://approve.tatarus.example""#,
        r#","topOrigin":"https://evil.example""#,
    ] {
        assert_eq!(
            Case::es256().with_client(with(members)).verify(),
            Err(AssertionError::CrossOrigin),
            "{members}"
        );
    }
    // A browser that predates crossOrigin omits it.
    assert!(Case::es256().with_client(with("")).verify().is_ok());
}

#[test]
fn client_data_is_one_strict_json_object() {
    let ch = Case::es256().challenge();
    for client in [
        // A reader that keeps the last duplicate would see the Verifier.
        format!(
            r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://evil.example","origin":"{ORIGIN}"}}"#
        ),
        format!(
            r#"{{"type":"webauthn.get","challenge":"AAAA","challenge":"{ch}","origin":"{ORIGIN}"}}"#
        ),
        format!(
            r#"{{"type":"webauthn.create","type":"webauthn.get","challenge":"{ch}","origin":"{ORIGIN}"}}"#
        ),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"{ORIGIN}""#),
        format!(r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"{ORIGIN}"}} "#) + "{}",
        "[]".to_owned(),
        r#""webauthn.get""#.to_owned(),
        "not json".to_owned(),
        String::new(),
    ] {
        assert!(
            matches!(
                Case::es256().with_client(client.clone()).verify(),
                Err(AssertionError::ClientData(_))
            ),
            "{client}"
        );
    }
}

#[test]
fn client_data_may_carry_other_members_in_any_order_and_layout() {
    let case = Case::es256();
    let ch = case.challenge();
    let client = format!(
        "{{\n  \"origin\": \"{ORIGIN}\",\n  \"challenge\": \"{ch}\",\n  \"type\": \"webauthn.get\",\n  \"crossOrigin\": false,\n  \"other_keys_can_be_added_here\": \"do not compare clientDataJSON against a template\"\n}}"
    );
    assert!(case.with_client(client).verify().is_ok());
}

#[test]
fn client_data_is_capped() {
    let ch = Case::es256().challenge();
    let padded = |n: usize| client_data(&ch, ORIGIN, &format!(r#","pad":"{}""#, "x".repeat(n)));
    let fill = MAX_CLIENT_DATA_BYTES - padded(0).len();
    assert_eq!(padded(fill).len(), MAX_CLIENT_DATA_BYTES);
    assert!(Case::es256().with_client(padded(fill)).verify().is_ok());
    assert_eq!(
        Case::es256().with_client(padded(fill + 1)).verify(),
        Err(AssertionError::ClientData("too large"))
    );
}

#[test]
fn the_authenticator_data_must_name_the_verifier() {
    for rp_id in [
        "tatarus.example",
        "evil.example",
        "approve.tatarus.example.",
        "Approve.tatarus.example",
        "",
    ] {
        let auth = auth_data(rp_id, UP | UV, 1, &[]);
        assert_eq!(
            Case::es256().with_auth(auth).verify(),
            Err(AssertionError::RpId),
            "{rp_id}"
        );
    }
}

#[test]
fn the_user_must_be_present_and_verified() {
    let with_flags = |flags| {
        Case::es256()
            .with_auth(auth_data(RP_ID, flags, 1, &[]))
            .verify()
    };
    assert_eq!(with_flags(UV), Err(AssertionError::UserNotPresent));
    assert_eq!(with_flags(0), Err(AssertionError::UserNotPresent));
    assert_eq!(with_flags(UP), Err(AssertionError::UserNotVerified));
    assert_eq!(
        with_flags(UP | BE | BS),
        Err(AssertionError::UserNotVerified)
    );
    // The reserved bits are not ours to judge.
    assert!(with_flags(UP | UV | 0x02 | 0x20).is_ok());
}

#[test]
fn authenticator_data_must_be_well_formed() {
    let refused = |auth: Vec<u8>| {
        matches!(
            Case::es256().with_auth(auth).verify(),
            Err(AssertionError::AuthenticatorData(_))
        )
    };
    let fixed = auth_data(RP_ID, UP | UV, 1, &[]);
    assert_eq!(fixed.len(), 37);
    for len in [0, 31, 32, 33, 36] {
        assert!(refused(fixed[..len].to_vec()), "{len}");
    }
    // Attested credential data belongs to registration.
    assert!(refused(auth_data(RP_ID, UP | UV | AT, 1, &[])));
    // Bytes after the fixed part with no extensions flag, and the flag with
    // nothing after it.
    assert!(refused(auth_data(RP_ID, UP | UV, 1, &[0xa0])));
    assert!(refused(auth_data(RP_ID, UP | UV | ED, 1, &[])));
    // Backed up, but not eligible to be.
    assert!(refused(auth_data(RP_ID, UP | UV | BS, 1, &[])));
}

#[test]
fn extensions_and_backup_state_are_accepted_and_reported() {
    let verify = |flags, ext: &[u8]| {
        Case::es256()
            .with_auth(auth_data(RP_ID, flags, 1, ext))
            .verify()
            .unwrap()
    };
    assert!(!verify(UP | UV | ED, &[0xa0]).backed_up);
    assert!(!verify(UP | UV | BE, &[]).backed_up);
    assert!(verify(UP | UV | BE | BS, &[]).backed_up);
}

#[test]
fn authenticator_data_is_capped() {
    let fill = MAX_AUTHENTICATOR_DATA_BYTES - 37;
    let at_cap = auth_data(RP_ID, UP | UV | ED, 1, &vec![0xa0; fill]);
    assert_eq!(at_cap.len(), MAX_AUTHENTICATOR_DATA_BYTES);
    assert!(Case::es256().with_auth(at_cap).verify().is_ok());
    let over = auth_data(RP_ID, UP | UV | ED, 1, &vec![0xa0; fill + 1]);
    assert_eq!(
        Case::es256().with_auth(over).verify(),
        Err(AssertionError::AuthenticatorData("too large"))
    );
}

#[test]
fn the_counter_must_move_forward_unless_the_authenticator_keeps_none() {
    let run = |stored: u32, new: u32| {
        let mut case = Case::es256().with_auth(auth_data(RP_ID, UP | UV, new, &[]));
        case.credential.sign_count = stored;
        case.verify().map(|v| v.sign_count)
    };
    assert_eq!(run(0, 0), Ok(0));
    assert_eq!(run(0, 1), Ok(1));
    assert_eq!(run(5, 6), Ok(6));
    assert_eq!(run(5, u32::MAX), Ok(u32::MAX));
    assert_eq!(run(5, 5), Err(AssertionError::Counter));
    assert_eq!(run(5, 4), Err(AssertionError::Counter));
    assert_eq!(run(5, 0), Err(AssertionError::Counter));
    assert_eq!(run(u32::MAX, u32::MAX), Err(AssertionError::Counter));
}

#[test]
fn only_the_key_holder_can_raise_the_cloned_authenticator_signal() {
    let mut case = Case::es256().with_auth(auth_data(RP_ID, UP | UV, 5, &[]));
    case.credential.sign_count = 5;
    case.signature = Key::es256().sign(&case.auth, &case.client);
    assert_eq!(case.verify(), Err(AssertionError::Signature));
}

#[test]
fn bytes_changed_after_signing_are_refused() {
    for make in makers() {
        let mut case = make();
        case.auth = auth_data(RP_ID, UP | UV, 2, &[]);
        assert_eq!(case.verify(), Err(AssertionError::Signature));

        let mut case = make();
        case.client = client_data(&case.challenge(), ORIGIN, r#","note":"x""#);
        assert_eq!(case.verify(), Err(AssertionError::Signature));

        let mut case = make();
        case.signature.pop();
        assert_eq!(case.verify(), Err(AssertionError::Signature));

        let mut case = make();
        case.signature.push(0);
        assert_eq!(case.verify(), Err(AssertionError::Signature));

        let mut case = make();
        let last = case.signature.len() - 1;
        case.signature[last] ^= 1;
        assert_eq!(case.verify(), Err(AssertionError::Signature));

        let mut case = make();
        case.signature.clear();
        assert_eq!(case.verify(), Err(AssertionError::Signature));
    }
}

#[test]
fn only_the_registered_key_counts() {
    for (make, other) in [
        (Case::es256 as fn() -> Case, Key::es256 as fn() -> Key),
        (Case::es256, Key::ed25519),
        (Case::ed25519, Key::ed25519),
        (Case::ed25519, Key::es256),
    ] {
        let mut case = make();
        case.signature = other().sign(&case.auth, &case.client);
        assert_eq!(case.verify(), Err(AssertionError::Signature));
    }
    // ES256 in fixed form rather than DER.
    let mut case = Case::es256();
    let Key::Es256(signer) = &case.key else {
        panic!("ES256 case");
    };
    let message = [&case.auth[..], &sha256(&case.client).0].concat();
    case.signature = signer.sign(&message).unwrap();
    assert_eq!(case.verify(), Err(AssertionError::Signature));
}

#[test]
fn an_assertion_from_another_credential_is_refused_first() {
    for presented in [&b"credential-2"[..], b"credential-", b"credential-1 ", b""] {
        let mut case = Case::es256();
        case.presented_id = presented.to_vec();
        // Even with every other part broken, the credential is checked first.
        case.signature.clear();
        assert_eq!(case.verify(), Err(AssertionError::UnknownCredential));
    }
}

#[test]
fn es256_signatures_round_trip_through_der() {
    let signer = Es256Signer::generate().unwrap();
    for i in 0..64_u8 {
        let fixed = signer.sign(&[i]).unwrap();
        assert_eq!(
            der_signature_to_fixed(&fixed_to_der(&fixed)).map(|f| f.to_vec()),
            Some(fixed)
        );
    }
    let short = der_signature_to_fixed(&der(&[0x01], &[0x7f])).unwrap();
    assert_eq!(short[..31], [0; 31]);
    assert_eq!(short[31], 0x01);
    assert_eq!(short[32..63], [0; 31]);
    assert_eq!(short[63], 0x7f);
    let widest = [&[0x00][..], &[0x80; 32]].concat();
    let fixed = der_signature_to_fixed(&der(&widest, &widest)).unwrap();
    assert_eq!(fixed, [0x80; 64]);
}

#[test]
fn es256_signatures_must_be_strict_der() {
    let r = [0x11; 32];
    let good = der(&r, &r);
    assert!(der_signature_to_fixed(&good).is_some());
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("negative", der(&[0x80; 32], &r)),
        ("negative s", der(&r, &[0xff])),
        ("leading zero not needed", der(&[0x00, 0x7f], &r)),
        (
            "two leading zeros",
            der(&[&[0, 0][..], &[0x80; 31]].concat(), &r),
        ),
        ("zero", der(&[0x00], &r)),
        ("zero s", der(&r, &[0x00])),
        ("empty integer", der(&[], &r)),
        ("33 bytes", der(&[0x01; 33], &r)),
        (
            "33 bytes after the sign byte",
            der(&[&[0][..], &[0x80; 33]].concat(), &r),
        ),
        ("empty", Vec::new()),
        ("bare tag", vec![0x30]),
        ("empty sequence", vec![0x30, 0x00]),
        ("r only", vec![0x30, 0x03, 0x02, 0x01, 0x01]),
    ];
    let mut set = good.clone();
    set[0] = 0x31;
    cases.push(("SET, not SEQUENCE", set));
    let mut bit_string = good.clone();
    bit_string[2] = 0x03;
    cases.push(("BIT STRING, not INTEGER", bit_string));
    let mut short_len = good.clone();
    short_len[1] -= 1;
    cases.push(("sequence length short", short_len));
    let mut long_len = good.clone();
    long_len[1] += 1;
    cases.push(("sequence length long", long_len));
    cases.push(("trailing byte", [&good[..], &[0]].concat()));
    cases.push((
        "long-form sequence length",
        [&[0x30, 0x81, good[1]][..], &good[2..]].concat(),
    ));
    cases.push((
        "long-form integer length",
        [
            &[0x30, good[1] + 1, 0x02, 0x81, 0x20][..],
            &r,
            &good[2 + 2 + 32..],
        ]
        .concat(),
    ));
    let third = [&good[2..], &[0x02, 0x01, 0x01]].concat();
    cases.push((
        "three integers",
        [&[0x30, u8::try_from(third.len()).unwrap()][..], &third].concat(),
    ));
    for (name, encoding) in cases {
        assert_eq!(der_signature_to_fixed(&encoding), None, "{name}");
    }
}

#[test]
fn the_relying_party_is_the_verifiers_own_https_origin() {
    let rp = RelyingParty::new(RP_ID, ORIGIN).unwrap();
    assert_eq!(rp.rp_id(), RP_ID);
    assert_eq!(rp.origin(), ORIGIN);
    let label63 = "a".repeat(63);
    let name253 = format!("{label63}.{label63}.{label63}.{}", "b".repeat(61));
    assert_eq!(name253.len(), 253);
    for (rp_id, origin) in [
        (RP_ID, "https://approve.tatarus.example:8443".to_owned()),
        (RP_ID, "https://approve.tatarus.example:1".to_owned()),
        (RP_ID, "https://approve.tatarus.example:65535".to_owned()),
        ("localhost", "https://localhost:8443".to_owned()),
        (
            "xn--bcher-kva.example",
            "https://xn--bcher-kva.example".to_owned(),
        ),
        ("a1.example", "https://a1.example".to_owned()),
        (
            &format!("{label63}.example"),
            format!("https://{label63}.example"),
        ),
        (&name253, format!("https://{name253}")),
    ] {
        assert!(RelyingParty::new(rp_id, &origin).is_ok(), "{origin}");
    }
    let label64 = "a".repeat(64);
    let name254 = format!("{label63}.{label63}.{label63}.{}", "b".repeat(62));
    assert_eq!(name254.len(), 254);
    let name255 = format!("{label63}.{label63}.{label63}.{label63}");
    for (rp_id, origin) in [
        (RP_ID, "http://approve.tatarus.example".to_owned()),
        (RP_ID, "approve.tatarus.example".to_owned()),
        (RP_ID, "https://approve.tatarus.example:443".to_owned()),
        (RP_ID, "https://approve.tatarus.example:0443".to_owned()),
        (RP_ID, "https://approve.tatarus.example:0".to_owned()),
        (RP_ID, "https://approve.tatarus.example:65536".to_owned()),
        (RP_ID, "https://approve.tatarus.example:+8443".to_owned()),
        (RP_ID, "https://approve.tatarus.example:84a3".to_owned()),
        (RP_ID, "https://approve.tatarus.example:".to_owned()),
        (RP_ID, "https://approve.tatarus.example/".to_owned()),
        (RP_ID, "https://approve.tatarus.example/approve".to_owned()),
        (RP_ID, "https://user@approve.tatarus.example".to_owned()),
        (RP_ID, "https://Approve.tatarus.example".to_owned()),
        // A parent domain would let sibling origins ask for assertions.
        ("tatarus.example", ORIGIN.to_owned()),
        ("other.example", ORIGIN.to_owned()),
        ("", "https://".to_owned()),
        ("192.0.2.1", "https://192.0.2.1".to_owned()),
        (
            "approve.tatarus.example.",
            "https://approve.tatarus.example.".to_owned(),
        ),
        ("-approve.example", "https://-approve.example".to_owned()),
        ("approve-.example", "https://approve-.example".to_owned()),
        ("approve..example", "https://approve..example".to_owned()),
        ("approve_x.example", "https://approve_x.example".to_owned()),
        (
            &format!("{label64}.example"),
            format!("https://{label64}.example"),
        ),
        (&name254, format!("https://{name254}")),
        (&name255, format!("https://{name255}")),
    ] {
        assert!(
            matches!(
                RelyingParty::new(rp_id, &origin),
                Err(AssertionError::Config(_))
            ),
            "{rp_id} {origin}"
        );
    }
}

// ---------------------------------------------------------------------------
// With a ticket
// ---------------------------------------------------------------------------

const T0: u64 = 1_700_000_000_000;

fn code_key() -> EntryCodeKey {
    let master = MasterKey::from_ikm(&[3; 32]).unwrap();
    EntryCodeKey::derive(&master, "tenant-a", 20_425).unwrap()
}

fn ticket(nonce: u8) -> Ticket {
    let subject = ApprovalSubject {
        tool_name: "db.execute".to_owned(),
        tool_pin: sha256(b"descriptor"),
        arguments: parse(
            br#"{"sql":"UPDATE accounts SET tier = 2 WHERE id = 7"}"#,
            &Limits::default(),
        )
        .unwrap(),
        idempotency_key: Some("idem-1".to_owned()),
        target: "https://db.internal.example/mcp".to_owned(),
        sub: "usr_alice".to_owned(),
        actor_chain: vec!["spiffe://prod/ns/a/sa/dba-agent".to_owned()],
        txn: "del-0001".to_owned(),
        policy_bundle_version: "42".to_owned(),
        holding_rules: vec!["dba::write".to_owned()],
        ticket_nonce: [nonce; 32],
        ticket_expires_at_ms: T0 + 48 * 3_600_000,
        preview_digest: None,
    };
    Ticket::new(TicketSpec {
        ticket_id: format!("tkt-{nonce}"),
        subject,
        tenant: "tenant-a".to_owned(),
        chain_owners: vec!["usr_owner".to_owned()],
        action_classes: vec![ActionClass::ProductionDatabase],
        destructive: false,
        holding_rules: vec![HoldingRule {
            id: "dba::write".to_owned(),
            approvers: ApproverSpec::Group {
                group: "dba".to_owned(),
                required: 1,
            },
        }],
        created_at_ms: T0,
        async_ttl_ms: None,
    })
    .unwrap()
}

/// What the browser and authenticator produce for `challenge_id` of `t`.
fn assertion_for(
    key: &Key,
    challenge_id: &[u8; 32],
    h: &Sha256Digest,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let challenge = URL_SAFE_NO_PAD.encode(webauthn_challenge(challenge_id, h));
    let client = client_data(&challenge, ORIGIN, "");
    let auth = auth_data(RP_ID, UP | UV, 1, &[]);
    let signature = key.sign(&auth, &client);
    (client, auth, signature)
}

#[test]
fn a_verified_assertion_approves_the_ticket_it_was_made_for_once() {
    let now = T0 + 60_000;
    let key = Key::es256();
    let mut credential = RegisteredCredential {
        approver: "usr_dba1".to_owned(),
        kind: PrincipalKind::Human,
        credential_id: b"credential-1".to_vec(),
        key: key.public(),
        sign_count: 0,
    };
    let standing = ApproverStanding {
        active: true,
        groups: vec!["dba".to_owned()],
    };
    let mut t = ticket(7);
    let challenge_id = t.issue_challenge(now).unwrap();
    let h = t.h();
    let (client, auth, signature) = assertion_for(&key, &challenge_id, &h);
    let response = AssertionResponse {
        credential_id: b"credential-1",
        client_data_json: &client,
        authenticator_data: &auth,
        signature: &signature,
    };
    let ceremony = Ceremony {
        challenge_id,
        h: &h,
        rule_id: "dba::write",
        entry_code: None,
    };
    let verified = verify_assertion(&rp(), &credential, &ceremony, &response).unwrap();
    credential.sign_count = verified.sign_count;
    let progress = t
        .record_approval(&verified.assertion, &standing, &code_key(), now)
        .unwrap();
    assert!(progress.approved);
    assert_eq!(t.state(now), TicketState::Approved);
    // Replayed: the counter has moved on, and the ticket will not take it.
    assert_eq!(
        verify_assertion(&rp(), &credential, &ceremony, &response),
        Err(AssertionError::Counter)
    );
    assert!(
        t.record_approval(&verified.assertion, &standing, &code_key(), now)
            .is_err()
    );
}

#[test]
fn an_assertion_for_one_ticket_cannot_approve_another() {
    let now = T0 + 60_000;
    let key = Key::ed25519();
    let credential = RegisteredCredential {
        approver: "usr_dba1".to_owned(),
        kind: PrincipalKind::Human,
        credential_id: b"credential-1".to_vec(),
        key: key.public(),
        sign_count: 0,
    };
    let mut a = ticket(1);
    let mut b = ticket(2);
    assert_ne!(a.h(), b.h());
    let id_a = a.issue_challenge(now).unwrap();
    let id_b = b.issue_challenge(now).unwrap();
    let (h_a, h_b) = (a.h(), b.h());
    // The approver was shown ticket A and signed its challenge.
    let (client, auth, signature) = assertion_for(&key, &id_a, &h_a);
    let response = AssertionResponse {
        credential_id: b"credential-1",
        client_data_json: &client,
        authenticator_data: &auth,
        signature: &signature,
    };
    for (challenge_id, h) in [(id_b, &h_b), (id_a, &h_b), (id_b, &h_a)] {
        let ceremony = Ceremony {
            challenge_id,
            h,
            rule_id: "dba::write",
            entry_code: None,
        };
        assert_eq!(
            verify_assertion(&rp(), &credential, &ceremony, &response),
            Err(AssertionError::Challenge)
        );
    }
}
