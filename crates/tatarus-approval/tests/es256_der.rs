//! An ES256 assertion signature is read as strict DER, so one signature has
//! one spelling.
//!
//! The method and the cases come from `crates/tatarus-crypto/tests/es256_der.rs`
//! in pull request #20 (commit `3d7be73`), where they test
//! `PublicKey::verify_es256_der`. Here every case goes through
//! [`verify_assertion`], which reads the DER with [`der_signature_to_fixed`]
//! and verifies the fixed form. Every case is built from an assertion that
//! verifies, so the only thing that can make a case fail is the way its
//! signature is written down. When that crate lands and the verifier calls
//! `verify_es256_der`, this table stays as the verifier's test.
//!
//! A lenient reader would give one signature several spellings, which matters
//! to anything that treats the bytes of a signature as an identifier.
//! Strictness does not make the bytes unique, though: `(r, n - s)` is a second
//! valid signature that anyone can compute. The last two tests show it, and
//! show that it cannot approve anything twice.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use tatarus_approval::webauthn::{
    ApproverKey, AssertionError, AssertionResponse, Ceremony, RegisteredCredential, RelyingParty,
    Verified, der_signature_to_fixed, encoded_challenge, verify_assertion,
};
use tatarus_approval::{
    ActionClass, ApprovalError, ApprovalSubject, ApproverSpec, ApproverStanding, EntryCodeKey,
    HoldingRule, PrincipalKind, Ticket, TicketSpec,
};
use tatarus_canon::{Limits, parse};
use tatarus_crypto::{Es256PublicKey, Es256Signer, MasterKey, Sha256Digest, sha256};

const RP_ID: &str = "approve.tatarus.example";
const ORIGIN: &str = "https://approve.tatarus.example";
const RULE: &str = "dba::write";
const APPROVER: &str = "usr_dba1";
/// User present (0x01) and user verified (0x04).
const FLAGS: u8 = 0x05;

/// The order of the P-256 group (SEC 2, section 2.4.2), big-endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// An assertion that verifies, with its signature as two 32-byte halves.
struct Sample {
    key: Es256PublicKey,
    credential: RegisteredCredential,
    challenge_id: [u8; 32],
    h: Sha256Digest,
    /// The entry code the approver typed, when the ticket needs one.
    entry_code: Option<String>,
    client_data: Vec<u8>,
    auth_data: Vec<u8>,
    /// What the authenticator signed: authenticator data ‖ SHA-256(client data).
    signed: Vec<u8>,
    r: [u8; 32],
    s: [u8; 32],
}

impl Sample {
    /// What the browser and authenticator return for `challenge_id` and `h`.
    fn sign(signer: &Es256Signer, challenge_id: [u8; 32], h: Sha256Digest, counter: u32) -> Self {
        let challenge = encoded_challenge(&challenge_id, &h);
        let client_data =
            format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}"}}"#)
                .into_bytes();
        let auth_data = [
            &sha256(RP_ID.as_bytes()).0[..],
            &[FLAGS],
            &counter.to_be_bytes(),
        ]
        .concat();
        let signed = [&auth_data[..], &sha256(&client_data).0].concat();
        let fixed = signer.sign(&signed).unwrap();
        let key = signer.public_key().unwrap();
        Self {
            credential: RegisteredCredential {
                approver: APPROVER.to_owned(),
                kind: PrincipalKind::Human,
                credential_id: b"credential-1".to_vec(),
                key: ApproverKey::Es256(key.clone()),
                sign_count: 0,
            },
            key,
            challenge_id,
            h,
            entry_code: None,
            client_data,
            auth_data,
            signed,
            r: fixed[..32].try_into().unwrap(),
            s: fixed[32..].try_into().unwrap(),
        }
    }

    /// The whole check, with `signature` in place of the one the
    /// authenticator returned.
    fn verify(&self, signature: &[u8]) -> Result<Verified, AssertionError> {
        let rp = RelyingParty::new(RP_ID, ORIGIN).unwrap();
        let ceremony = Ceremony {
            challenge_id: self.challenge_id,
            h: &self.h,
            rule_id: RULE,
            entry_code: self.entry_code.as_deref(),
        };
        let response = AssertionResponse {
            credential_id: &self.credential.credential_id,
            client_data_json: &self.client_data,
            authenticator_data: &self.auth_data,
            signature,
        };
        verify_assertion(&rp, &self.credential, &ceremony, &response)
    }
}

/// Signs fresh assertions until the halves have the shape `want` asks for.
/// The top bit of each half decides whether DER pads it, and a leading zero
/// byte decides whether the INTEGER is shorter than 32 bytes, so the cases
/// that depend on either need each shape.
fn sample(want: impl Fn(&[u8; 32], &[u8; 32]) -> bool) -> Sample {
    let signer = Es256Signer::generate().unwrap();
    let h = sha256(b"the request the approver was shown");
    for attempt in 0..4096_u32 {
        let sample = Sample::sign(&signer, sha256(&attempt.to_be_bytes()).0, h, 1);
        if want(&sample.r, &sample.s) {
            return sample;
        }
    }
    panic!("no signature of the wanted shape in 4096 attempts");
}

fn top_bit(half: &[u8; 32]) -> bool {
    half[0] & 0x80 != 0
}

/// DER length, short form below 128 and the minimal long form above.
fn length(len: usize) -> Vec<u8> {
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => vec![short],
        Ok(one) => vec![0x81, one],
        Err(_) => panic!("a P-256 signature is shorter than 256 bytes"),
    }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(length(body.len()));
    out.extend_from_slice(body);
    out
}

/// The body of the minimal INTEGER for `value`: no redundant leading zero,
/// and one zero byte in front when the top bit is set so it stays positive.
fn minimal_body(value: &[u8]) -> Vec<u8> {
    let first = value
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(value.len() - 1);
    let stripped = &value[first..];
    let mut body = Vec::new();
    if stripped[0] & 0x80 != 0 {
        body.push(0);
    }
    body.extend_from_slice(stripped);
    body
}

fn integer(value: &[u8]) -> Vec<u8> {
    tlv(0x02, &minimal_body(value))
}

/// An INTEGER whose body is exactly `body`, with the minimal header.
fn integer_with_body(body: &[u8]) -> Vec<u8> {
    tlv(0x02, body)
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// The one correct DER spelling of `r` and `s`.
fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    sequence(&[integer(r), integer(s)])
}

/// `a + b` for two big-endian 32-byte numbers, as 33 bytes.
fn add(a: &[u8; 32], b: &[u8; 32]) -> Vec<u8> {
    let mut out = vec![0_u8; 33];
    let mut carry = 0_u16;
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i + 1] = u8::try_from(sum & 0xff).unwrap();
        carry = sum >> 8;
    }
    out[0] = u8::try_from(carry).unwrap();
    out
}

/// `a - b` for two big-endian 32-byte numbers with `a >= b`.
fn sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let mut borrow = 0_i16;
    for i in (0..32).rev() {
        let mut diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = 0;
        if diff < 0 {
            diff += 256;
            borrow = 1;
        }
        out[i] = u8::try_from(diff).unwrap();
    }
    assert_eq!(borrow, 0, "a < b");
    out
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

/// Records a failure unless the whole check refuses `signature` as a bad
/// signature. Any other answer, an acceptance or a refusal for some other
/// reason, means the case did not test the signature.
fn refused(sample: &Sample, name: &str, signature: &[u8], failures: &mut Vec<String>) {
    match sample.verify(signature) {
        Err(AssertionError::Signature) => {}
        other => failures.push(format!("{name}: {other:?} for {}", hex(signature))),
    }
}

/// A case that spells the sample's own r and s another way. It is checked
/// against a deliberately lenient reader first: if that reader does not
/// accept it, it is not the same signature, and refusing it proves nothing
/// about strictness.
fn respelled(sample: &Sample, name: &str, signature: &[u8], failures: &mut Vec<String>) {
    if !lenient_accepts(sample, signature) {
        failures.push(format!(
            "{name}: the lenient control rejects it too, so the case is not a respelling: {}",
            hex(signature)
        ));
    }
    refused(sample, name, signature, failures);
}

/// Whether a reader as lenient as BER allows would take `signature` for the
/// sample's: any length form, any run of leading zeros, a negative INTEGER
/// read as unsigned, and whatever follows the second INTEGER ignored. Such a
/// reader hands r and s to the plain 64-byte verifier.
fn lenient_accepts(sample: &Sample, signature: &[u8]) -> bool {
    lenient(signature)
        .is_some_and(|(r, s)| sample.key.verify(&sample.signed, &[r, s].concat()).is_ok())
}

/// The control reader. It exists to show that the cases carry a valid
/// signature in another spelling, so that a verifier built on a lenient
/// parse would accept them. It is not part of any product.
fn lenient(signature: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    /// A tag, a length (`None` when indefinite) and the bytes after the header.
    fn header(input: &[u8]) -> Option<(u8, Option<usize>, &[u8])> {
        let (&tag, rest) = input.split_first()?;
        let (&first, rest) = rest.split_first()?;
        match first {
            0x80 => Some((tag, None, rest)),
            short if short < 0x80 => Some((tag, Some(usize::from(short)), rest)),
            long => {
                let (digits, rest) = rest.split_at_checked(usize::from(long & 0x7f))?;
                let len = digits.iter().try_fold(0_usize, |acc, &digit| {
                    acc.checked_mul(256)?.checked_add(usize::from(digit))
                })?;
                Some((tag, Some(len), rest))
            }
        }
    }
    fn integer(input: &[u8]) -> Option<([u8; 32], &[u8])> {
        let (tag, len, rest) = header(input)?;
        if tag != 0x02 {
            return None;
        }
        let (body, rest) = rest.split_at_checked(len?)?;
        let first = body.iter().position(|&b| b != 0).unwrap_or(body.len());
        let digits = body.get(first..)?;
        let mut out = [0_u8; 32];
        out.get_mut(32_usize.checked_sub(digits.len())?..)?
            .copy_from_slice(digits);
        Some((out, rest))
    }
    let (tag, _declared, inner) = header(signature)?;
    if tag != 0x30 {
        return None;
    }
    let (r, rest) = integer(inner)?;
    let (s, _ignored) = integer(rest)?;
    Some((r, s))
}

#[test]
fn the_correct_spelling_verifies() {
    for (name, shape) in [
        (
            "neither half padded",
            (|r: &[u8; 32], s: &[u8; 32]| !top_bit(r) && !top_bit(s))
                as fn(&[u8; 32], &[u8; 32]) -> bool,
        ),
        ("both halves padded", |r, s| top_bit(r) && top_bit(s)),
        ("r padded", |r, s| top_bit(r) && !top_bit(s)),
        ("s padded", |r, s| !top_bit(r) && top_bit(s)),
        // The INTEGER is shorter than 32 bytes, so the fixed form is
        // right-aligned. A reader that got this wrong would refuse about one
        // honest signature in 128.
        ("r shorter than 32 bytes", |r, _| r[0] == 0),
        ("s shorter than 32 bytes", |_, s| s[0] == 0),
    ] {
        let sample = sample(shape);
        let signature = der(&sample.r, &sample.s);
        assert_eq!(
            der_signature_to_fixed(&signature).map(|f| f.to_vec()),
            Some([sample.r, sample.s].concat()),
            "{name}"
        );
        let verified = sample.verify(&signature).unwrap();
        assert_eq!(verified.assertion.h(), &sample.h, "{name}");
    }
}

#[test]
fn every_other_spelling_of_the_same_signature_is_refused() {
    let plain = sample(|r, s| !top_bit(r) && !top_bit(s));
    let r_padded = sample(|r, s| top_bit(r) && !top_bit(s));
    let s_padded = sample(|r, s| !top_bit(r) && top_bit(s));
    let both_padded = sample(|r, s| top_bit(r) && top_bit(s));
    let mut failures = Vec::new();

    // The baselines the cases below are written from.
    for sample in [&plain, &r_padded, &s_padded, &both_padded] {
        sample.verify(&der(&sample.r, &sample.s)).unwrap();
    }

    // Padding that DER does not allow. The upstream verifier caps the input
    // at 72 bytes, the length of a signature whose halves are both padded,
    // so the cases are built from the three shapes that leave room. This
    // verifier has no separate cap; its parser refuses every long-form
    // length.
    for (name, sample) in [
        ("neither half padded", &plain),
        ("r padded", &r_padded),
        ("s padded", &s_padded),
    ] {
        let mut r_body = vec![0];
        r_body.extend(minimal_body(&sample.r));
        respelled(
            sample,
            &format!("{name}: a redundant leading zero on r"),
            &sequence(&[integer_with_body(&r_body), integer(&sample.s)]),
            &mut failures,
        );
        let mut s_body = vec![0];
        s_body.extend(minimal_body(&sample.s));
        respelled(
            sample,
            &format!("{name}: a redundant leading zero on s"),
            &sequence(&[integer(&sample.r), integer_with_body(&s_body)]),
            &mut failures,
        );
    }
    // A negative INTEGER: the top bit is set and there is no zero pad. A
    // parser that reads it as unsigned would accept it.
    respelled(
        &both_padded,
        "r written without its pad (a negative INTEGER)",
        &sequence(&[integer_with_body(&both_padded.r), integer(&both_padded.s)]),
        &mut failures,
    );
    respelled(
        &both_padded,
        "s written without its pad (a negative INTEGER)",
        &sequence(&[integer(&both_padded.r), integer_with_body(&both_padded.s)]),
        &mut failures,
    );

    // Lengths that BER allows and DER does not.
    let correct = der(&plain.r, &plain.s);
    let inner = &correct[2..];
    let mut long_outer = vec![0x30, 0x81, u8::try_from(inner.len()).unwrap()];
    long_outer.extend_from_slice(inner);
    respelled(
        &plain,
        "outer length in long form",
        &long_outer,
        &mut failures,
    );
    let mut indefinite = vec![0x30, 0x80];
    indefinite.extend_from_slice(inner);
    indefinite.extend_from_slice(&[0, 0]);
    respelled(
        &plain,
        "outer length indefinite",
        &indefinite,
        &mut failures,
    );
    let r_long = {
        let mut out = vec![0x02, 0x81, 0x20];
        out.extend_from_slice(&plain.r);
        out
    };
    respelled(
        &plain,
        "INTEGER length in long form",
        &sequence(&[r_long, integer(&plain.s)]),
        &mut failures,
    );

    // Structure that is not an ECDSA signature.
    let r = integer(&plain.r);
    let s = integer(&plain.s);
    refused(&plain, "an empty SEQUENCE", &[0x30, 0x00], &mut failures);
    respelled(
        &plain,
        "a NULL inside the SEQUENCE after s",
        &sequence(&[r.clone(), s.clone(), vec![0x05, 0x00]]),
        &mut failures,
    );
    refused(
        &plain,
        "one INTEGER only",
        &sequence(std::slice::from_ref(&r)),
        &mut failures,
    );
    refused(
        &plain,
        "a SET in place of the SEQUENCE",
        &tlv(0x31, &[r.clone(), s.clone()].concat()),
        &mut failures,
    );
    refused(
        &plain,
        "a primitive SEQUENCE tag",
        &tlv(0x10, &[r.clone(), s.clone()].concat()),
        &mut failures,
    );
    refused(
        &plain,
        "an OCTET STRING for r",
        &sequence(&[tlv(0x04, &plain.r), s.clone()]),
        &mut failures,
    );
    refused(
        &plain,
        "a BIT STRING for s",
        &sequence(&[r.clone(), tlv(0x03, &[&[0][..], &plain.s].concat())]),
        &mut failures,
    );
    let mut short_outer = correct.clone();
    short_outer[1] -= 1;
    respelled(
        &plain,
        "the SEQUENCE ends one byte early",
        &short_outer,
        &mut failures,
    );
    let mut long_declared = correct.clone();
    long_declared[1] += 1;
    respelled(
        &plain,
        "the SEQUENCE declares one byte too many",
        &long_declared,
        &mut failures,
    );
    let mut trailing_inside = correct.clone();
    trailing_inside.push(0);
    trailing_inside[1] += 1;
    respelled(
        &plain,
        "a zero byte inside the SEQUENCE after s",
        &trailing_inside,
        &mut failures,
    );

    // Values that are not in 1..n.
    let zero = [0_u8; 32];
    refused(
        &plain,
        "r is zero",
        &sequence(&[integer(&zero), s.clone()]),
        &mut failures,
    );
    refused(
        &plain,
        "s is zero",
        &sequence(&[r.clone(), integer(&zero)]),
        &mut failures,
    );
    refused(
        &plain,
        "r and s are zero",
        &sequence(&[integer(&zero), integer(&zero)]),
        &mut failures,
    );
    refused(
        &plain,
        "r has no digits",
        &sequence(&[tlv(0x02, &[]), s.clone()]),
        &mut failures,
    );
    refused(
        &plain,
        "r is n",
        &sequence(&[integer(&N), s.clone()]),
        &mut failures,
    );
    refused(
        &plain,
        "s is n",
        &sequence(&[r.clone(), integer(&N)]),
        &mut failures,
    );
    // r + n and s + n are congruent to r and s modulo n. A parser that
    // reduces them would accept the same signature under a second spelling.
    refused(
        &plain,
        "r + n",
        &sequence(&[tlv(0x02, &minimal_body(&add(&plain.r, &N))), s.clone()]),
        &mut failures,
    );
    refused(
        &plain,
        "s + n",
        &sequence(&[r.clone(), tlv(0x02, &minimal_body(&add(&plain.s, &N)))]),
        &mut failures,
    );

    assert!(
        failures.is_empty(),
        "{} spelling(s) of a signature were not refused:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn the_table_notices_what_it_is_there_to_notice() {
    // The table above passes when every case is refused as a bad signature.
    // These checks make sure it cannot pass for the wrong reason: an accepted
    // signature is recorded, so is a refusal for some reason other than the
    // signature, and so is a case that the lenient control does not read as
    // the sample's own signature.
    let mut sample = sample(|_, _| true);
    let correct = der(&sample.r, &sample.s);

    let mut failures = Vec::new();
    refused(&sample, "the correct spelling", &correct, &mut failures);
    assert_eq!(failures.len(), 1, "an accepted signature is not recorded");

    // The page sends back a challenge id the client data does not answer, so
    // the check stops before it reaches the signature.
    sample.challenge_id[0] ^= 1;
    let mut failures = Vec::new();
    refused(
        &sample,
        "refused before the signature",
        &correct,
        &mut failures,
    );
    assert_eq!(
        failures.len(),
        1,
        "a refusal for another reason is not recorded"
    );
    assert!(failures[0].contains("Challenge"), "{failures:?}");
    sample.challenge_id[0] ^= 1;

    let mut failures = Vec::new();
    respelled(&sample, "an empty SEQUENCE", &[0x30, 0x00], &mut failures);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].contains("not a respelling"), "{failures:?}");
}

#[test]
fn the_malleable_twin_verifies_so_signature_bytes_are_not_an_identifier() {
    // (r, n - s) is a second valid signature of the same assertion that
    // anyone can compute. DER strictness does not remove it, so nothing may
    // key on the bytes of a signature.
    let sample = sample(|_, _| true);
    let twin = sub(&N, &sample.s);
    assert_ne!(twin, sample.s);
    let original = sample.verify(&der(&sample.r, &sample.s)).unwrap();
    let copy = sample.verify(&der(&sample.r, &twin)).unwrap();
    assert_eq!(copy, original);
}

#[test]
fn the_malleable_twin_cannot_approve_twice() {
    // The worst case for the twin: an authenticator that keeps no signature
    // counter, so the counter check cannot refuse a second presentation, and
    // a rule that needs two approvals, so the ticket is still pending after
    // the first. What refuses the twin is that the challenge it answers has
    // been used, and that one approver counts once per rule.
    let now = T0 + 60_000;
    let mut t = ticket(2);
    let challenge_id = t.issue_challenge(now).unwrap();
    let signer = Es256Signer::generate().unwrap();
    let mut sample = Sample::sign(&signer, challenge_id, t.h(), 0);
    // Two approvers are needed, so the approver also types the entry code.
    assert!(t.requires_entry_mode());
    sample.entry_code = Some(code_key().code(&t.h()).as_str().to_owned());
    let standing = ApproverStanding {
        active: true,
        groups: vec!["dba".to_owned()],
    };

    let original = sample.verify(&der(&sample.r, &sample.s)).unwrap();
    let progress = t
        .record_approval(&original.assertion, &standing, &code_key(), now)
        .unwrap();
    assert!(!progress.approved, "one of two approvals");

    let twin = sample.verify(&der(&sample.r, &sub(&N, &sample.s))).unwrap();
    assert_eq!(
        t.record_approval(&twin.assertion, &standing, &code_key(), now),
        Err(ApprovalError::ChallengeInvalid)
    );
}

// ---------------------------------------------------------------------------
// The ticket for the last test
// ---------------------------------------------------------------------------

const T0: u64 = 1_700_000_000_000;

fn code_key() -> EntryCodeKey {
    let master = MasterKey::from_ikm(&[3; 32]).unwrap();
    EntryCodeKey::derive(&master, "tenant-a", 20_425).unwrap()
}

/// A ticket whose one holding rule needs `required` approvals from `dba`.
fn ticket(required: u8) -> Ticket {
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
        holding_rules: vec![RULE.to_owned()],
        ticket_nonce: [9; 32],
        ticket_expires_at_ms: T0 + 48 * 3_600_000,
        preview_digest: None,
    };
    Ticket::new(TicketSpec {
        ticket_id: "tkt-twin".to_owned(),
        subject,
        tenant: "tenant-a".to_owned(),
        chain_owners: vec!["usr_owner".to_owned()],
        action_classes: vec![ActionClass::ProductionDatabase],
        destructive: false,
        holding_rules: vec![HoldingRule {
            id: RULE.to_owned(),
            approvers: ApproverSpec::Group {
                group: "dba".to_owned(),
                required,
            },
        }],
        created_at_ms: T0,
        async_ttl_ms: None,
    })
    .unwrap()
}
