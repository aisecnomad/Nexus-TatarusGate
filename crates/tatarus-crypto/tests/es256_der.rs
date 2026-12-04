//! `PublicKey::verify_es256_der` reads an ECDSA signature as strict DER.
//!
//! A WebAuthn assertion carries its ES256 signature in ASN.1 DER, and the
//! library under this crate does the parsing. This file asks what that parser
//! refuses. Every case is built from a signature that verifies, so the only
//! thing that can make a case fail to verify is the way it is written down.
//! A lenient parser would let one signature have several spellings, which
//! matters to anything that treats the bytes of a signature as an identifier.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use tatarus_crypto::{PublicKey, SignatureAlgorithm, SignatureError, SigningKey};

/// The order of the P-256 group (SEC 2, section 2.4.2), big-endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// A key, a message, and a signature of it as its two 32-byte halves.
struct Sample {
    key: PublicKey,
    message: Vec<u8>,
    r: [u8; 32],
    s: [u8; 32],
}

/// Signs fresh messages until the halves have the shape `want` asks for. The
/// top bit of each half decides whether DER pads it, so the cases that depend
/// on padding need both shapes.
fn sample(want: impl Fn(&[u8; 32], &[u8; 32]) -> bool) -> Sample {
    let signing = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    for attempt in 0..4096_u32 {
        let message = format!("assertion {attempt}").into_bytes();
        let fixed = signing.sign(&message).unwrap();
        let r: [u8; 32] = fixed[..32].try_into().unwrap();
        let s: [u8; 32] = fixed[32..].try_into().unwrap();
        if want(&r, &s) {
            return Sample {
                key: signing.public_key(),
                message,
                r,
                s,
            };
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

/// An INTEGER whose body is exactly `body`, with the minimal header.
fn integer_with_body(body: &[u8]) -> Vec<u8> {
    tlv(0x02, body)
}

/// The longest encoding `verify_es256_der` reads at all. It is also the
/// longest correct spelling: both halves padded, 2 + (2 + 33) + (2 + 33).
const LONGEST_READ: usize = 72;

fn refused(sample: &Sample, name: &str, signature: &[u8], failures: &mut Vec<String>) {
    // A case longer than the cap is refused by the cap, before the parser sees
    // it, and so says nothing about the parser. Build each case to fit.
    assert!(
        signature.len() <= LONGEST_READ,
        "{name}: {} bytes would meet the length cap, not the parser",
        signature.len()
    );
    match sample.key.verify_es256_der(&sample.message, signature) {
        Err(SignatureError::Invalid) => {}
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

/// Whether a reader that is as lenient as BER allows would take `signature`
/// for the sample's: any length form, any run of leading zeros, a negative
/// INTEGER read as unsigned, and whatever follows the second INTEGER ignored.
/// Such a reader hands r and s to the plain 64-byte verifier.
fn lenient_accepts(sample: &Sample, signature: &[u8]) -> bool {
    lenient(signature)
        .is_some_and(|(r, s)| sample.key.verify(&sample.message, &[r, s].concat()).is_ok())
}

/// The control reader. It exists to show that the cases above carry a valid
/// signature in another spelling, so that a verifier built on a lenient parse
/// would accept them. It is not part of any product.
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

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

#[test]
fn the_correct_spelling_verifies() {
    for shape in [
        (|r: &[u8; 32], s: &[u8; 32]| !top_bit(r) && !top_bit(s))
            as fn(&[u8; 32], &[u8; 32]) -> bool,
        |r, s| top_bit(r) && top_bit(s),
        |r, s| top_bit(r) && !top_bit(s),
        |r, s| !top_bit(r) && top_bit(s),
    ] {
        let sample = sample(shape);
        sample
            .key
            .verify_es256_der(&sample.message, &der(&sample.r, &sample.s))
            .unwrap();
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
        sample
            .key
            .verify_es256_der(&sample.message, &der(&sample.r, &sample.s))
            .unwrap();
    }

    // Padding that DER does not allow. A signature whose halves are both
    // padded is already as long as the cap, so an extra byte on it meets the
    // cap and not the parser: the cases use the three that leave room.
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
    // r + n and s + n are congruent to r and s modulo n. A parser that reduces
    // them would accept the same signature under a second spelling.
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
    // The table above passes when every case is refused. These two checks
    // make sure it cannot pass for the wrong reason: an accepted signature
    // is recorded, and so is a case that the lenient control does not read as
    // the sample's own signature.
    let sample = sample(|_, _| true);

    let mut failures = Vec::new();
    refused(
        &sample,
        "the correct spelling",
        &der(&sample.r, &sample.s),
        &mut failures,
    );
    assert_eq!(failures.len(), 1, "an accepted signature is not recorded");

    let mut failures = Vec::new();
    respelled(&sample, "an empty SEQUENCE", &[0x30, 0x00], &mut failures);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].contains("not a respelling"), "{failures:?}");
}

#[test]
fn the_malleable_twin_verifies_so_signature_bytes_are_not_an_identifier() {
    // (r, n - s) is a second valid signature of the same message that anyone
    // can compute. DER strictness does not remove it, and a caller that keys
    // anything on the bytes of a signature has to know.
    let sample = sample(|_, _| true);
    let twin = sub(&N, &sample.s);
    assert_ne!(twin, sample.s);
    sample
        .key
        .verify_es256_der(&sample.message, &der(&sample.r, &twin))
        .unwrap();
}

#[test]
fn der_of_the_wrong_message_or_key_is_refused() {
    let one = sample(|_, _| true);
    let other = sample(|_, _| true);
    let signature = der(&one.r, &one.s);
    let mut message = one.message.clone();
    message.push(b'!');
    assert_eq!(
        one.key.verify_es256_der(&message, &signature),
        Err(SignatureError::Invalid)
    );
    assert_eq!(
        other.key.verify_es256_der(&one.message, &signature),
        Err(SignatureError::Invalid)
    );
}
