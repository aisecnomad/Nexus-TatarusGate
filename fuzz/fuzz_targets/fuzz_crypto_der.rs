#![no_main]
//! ES256 signatures in ASN.1 DER and the DER key documents (tatarus-crypto
//! `sig`): `PublicKey::verify_es256_der`, `PublicKey::from_spki_der`,
//! `SigningKey::from_pkcs8` and the point checks of `PublicKey::from_bytes`.
//!
//! Inputs are bounded by the crate's own limits: 72 bytes for a DER
//! signature and 512 for a PKCS#8 document; anything longer must be refused
//! for its length. The first byte picks a mode.
//!
//! * **DER signatures**, raw, edited from a signature OpenSSL made, or a
//!   valid `(r, s)` written in a fuzzed non-canonical spelling (long-form
//!   lengths, extra zero bytes, a missing sign byte, other tags, trailing
//!   bytes). The library's DER reading is differentially checked against a
//!   strict DER decoder written here plus the fixed-form check of the same
//!   key: `verify_es256_der` must accept exactly the strict DER encodings of
//!   a signature that verifies, so any second spelling of a valid signature
//!   is refused. An Ed25519 key answers `WrongAlgorithm` whatever the bytes.
//! * **PKCS#8**, raw or edited from OpenSSL-made keys. An accepted document
//!   is exactly one DER SEQUENCE (checked by an independent reading), is
//!   never accepted as both algorithms, re-encodes with `to_pkcs8` to a
//!   document that reads back as the same key, signs what its public key
//!   verifies, and stops being accepted when a byte is appended.
//! * **SubjectPublicKeyInfo**, raw or edited. Accepted exactly when the
//!   bytes are the RFC 5480 / RFC 8410 prefix and a key `from_bytes`
//!   accepts; `to_spki_der` gives the input back.
//! * **P-256 points**, fuzzed or derived from known points (negated, a
//!   coordinate plus p, a bit flipped, compressed or hybrid form). The
//!   on-curve decision is compared with field arithmetic written here, and
//!   the raw, SPKI and JWK readers must agree on every point.
//! * **Ed25519 keys**: an accepted key is the canonical encoding (y below
//!   2^255 - 19, by an independent comparison) and the three readers agree.

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tatarus_crypto::{
    b64url_encode, sha256, KeyError, PublicKey, SignatureAlgorithm, SignatureError, SigningKey,
};

/// The longest DER encoding of a P-256 signature the crate reads.
const MAX_DER: usize = 72;
/// The longest PKCS#8 document the crate reads.
const MAX_PKCS8: usize = 512;

// Test vectors of tatarus-crypto (`sig::testkeys`), made with OpenSSL 3.0.13.
const MESSAGE: &[u8] = b"tatarusgate cross-implementation vector: ECDSA P-256 with SHA-256";
const P256_PKCS8: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104206ab76ee1eed84f6e79aaa33445ab5a1f1615a3accc14cd3d4e9aba1ad36d2253a1440342000439d207f637b5cad5c3eb70e421c5a541f4092121ec3145e3dd2027a29653e6d05ca9359ee75be82f2138fb35180f42ce544cf9807d1e8041333f8ebc829e5d48";
const P256_SPKI: &str = "3059301306072a8648ce3d020106082a8648ce3d0301070342000439d207f637b5cad5c3eb70e421c5a541f4092121ec3145e3dd2027a29653e6d05ca9359ee75be82f2138fb35180f42ce544cf9807d1e8041333f8ebc829e5d48";
const P256_SIG_DER: &str = "3045022038eee0c1cfee909e4357051ad055e1c9571bdb9ea271f40f950e28ca386bdf9f022100ed6f85195da55a7ec31b581f0065c95d6bf7f83a965dea3f9877b1c8dd4b312f";
const P256_SIG_FIXED: &str = "38eee0c1cfee909e4357051ad055e1c9571bdb9ea271f40f950e28ca386bdf9fed6f85195da55a7ec31b581f0065c95d6bf7f83a965dea3f9877b1c8dd4b312f";
const P256_SIG_TWIN: &str = "38eee0c1cfee909e4357051ad055e1c9571bdb9ea271f40f950e28ca386bdf9f12907ae5a25aa5823ce4a7e0ff9a36a250ef027310b9b4455b4218fa1f17f422";
const ED_PKCS8: &str = "302e020100300506032b6570042204204f4025be90a0979289005d1fc8d34b3f9cc702f350b737f43cb7bbe592f1b55d";
const ED_SPKI: &str =
    "302a300506032b6570032100809798420d767c479e1fbdcb92c5e8ad59692ac67967c686c075a998ed3604d1";

// SubjectPublicKeyInfo before the key: RFC 5480 (id-ecPublicKey,
// prime256v1, BIT STRING of 66 bytes) and RFC 8410 (id-Ed25519, BIT STRING
// of 33 bytes).
const P256_SPKI_HEAD: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200";
const ED_SPKI_HEAD: &str = "302a300506032b6570032100";

// P-256 (SEC 2, FIPS 186-4): the field prime, the curve constant b and the
// base point.
const FIELD_P: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
const CURVE_B: &str = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";
const BASE_X: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
const BASE_Y: &str = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
// RFC 7515 appendix A.3, as base64url coordinates.
const RFC7515_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
const RFC7515_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("test vector hex"))
        .collect()
}

fn array32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("32 bytes")
}

// ---- P-256 field arithmetic, for the on-curve reference ------------------

/// A 256-bit number, least significant limb first.
type U256 = [u64; 4];

fn u256(be: &[u8; 32]) -> U256 {
    let mut out = [0u64; 4];
    for (i, chunk) in be.chunks_exact(8).enumerate() {
        out[3 - i] = u64::from_be_bytes(chunk.try_into().expect("8 bytes"));
    }
    out
}

fn to_be(x: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&x[3 - i].to_be_bytes());
    }
    out
}

fn lt(a: &U256, b: &U256) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

fn add(a: &U256, b: &U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut carry = false;
    for i in 0..4 {
        let (s, c1) = a[i].overflowing_add(b[i]);
        let (s, c2) = s.overflowing_add(u64::from(carry));
        out[i] = s;
        carry = c1 || c2;
    }
    (out, carry)
}

fn sub(a: &U256, b: &U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (d, b1) = a[i].overflowing_sub(b[i]);
        let (d, b2) = d.overflowing_sub(u64::from(borrow));
        out[i] = d;
        borrow = b1 || b2;
    }
    (out, borrow)
}

/// `a + b mod p` for `a, b < p`.
fn add_mod(a: &U256, b: &U256, p: &U256) -> U256 {
    let (s, carry) = add(a, b);
    if carry || !lt(&s, p) {
        sub(&s, p).0
    } else {
        s
    }
}

/// `a - b mod p` for `a, b < p`.
fn sub_mod(a: &U256, b: &U256, p: &U256) -> U256 {
    let (d, borrow) = sub(a, b);
    if borrow {
        add(&d, p).0
    } else {
        d
    }
}

/// `a * b mod p` for `a, b < p`, by doubling and adding: slow and plainly
/// correct.
fn mul_mod(a: &U256, b: &U256, p: &U256) -> U256 {
    let mut r = [0u64; 4];
    for i in (0..256).rev() {
        r = add_mod(&r, &r, p);
        if (b[i / 64] >> (i % 64)) & 1 == 1 {
            r = add_mod(&r, a, p);
        }
    }
    r
}

/// Whether `(x, y)` is an affine point of P-256 with both coordinates
/// reduced: `y^2 = x^3 - 3x + b (mod p)`, `x, y < p`.
fn reference_on_curve(x: &[u8; 32], y: &[u8; 32]) -> bool {
    let f = fixture();
    let (x, y) = (u256(x), u256(y));
    if !lt(&x, &f.p) || !lt(&y, &f.p) {
        return false;
    }
    let x3 = mul_mod(&mul_mod(&x, &x, &f.p), &x, &f.p);
    let three_x = add_mod(&add_mod(&x, &x, &f.p), &x, &f.p);
    let rhs = add_mod(&sub_mod(&x3, &three_x, &f.p), &f.b, &f.p);
    mul_mod(&y, &y, &f.p) == rhs
}

// ---- Fixture ---------------------------------------------------------------

struct Fixture {
    p256: PublicKey,
    ed: PublicKey,
    sig_der: Vec<u8>,
    sig_fixed: Vec<u8>,
    sig_twin: Vec<u8>,
    pkcs8: Vec<Vec<u8>>,
    spki: Vec<Vec<u8>>,
    /// Points known to be on the curve.
    points: Vec<([u8; 32], [u8; 32])>,
    p: U256,
    b: U256,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let p256 = PublicKey::from_spki_der(&hex(P256_SPKI)).expect("P-256 test key");
        let ed = PublicKey::from_spki_der(&hex(ED_SPKI)).expect("Ed25519 test key");
        let es_signer = SigningKey::from_pkcs8(SignatureAlgorithm::Es256, &hex(P256_PKCS8))
            .expect("P-256 PKCS#8");
        let ed_signer = SigningKey::from_pkcs8(SignatureAlgorithm::Ed25519, &hex(ED_PKCS8))
            .expect("Ed25519 PKCS#8");
        let pkcs8 = vec![
            hex(P256_PKCS8),
            hex(ED_PKCS8),
            es_signer.to_pkcs8().expect("re-encode").to_vec(),
            ed_signer.to_pkcs8().expect("re-encode").to_vec(),
        ];
        let rfc_x = tatarus_crypto::b64url_decode_strict(RFC7515_X).expect("RFC 7515 x");
        let rfc_y = tatarus_crypto::b64url_decode_strict(RFC7515_Y).expect("RFC 7515 y");
        let point = p256.as_bytes();
        let fixture = Fixture {
            sig_der: hex(P256_SIG_DER),
            sig_fixed: hex(P256_SIG_FIXED),
            sig_twin: hex(P256_SIG_TWIN),
            spki: vec![hex(P256_SPKI), hex(ED_SPKI)],
            points: vec![
                (array32(&hex(BASE_X)), array32(&hex(BASE_Y))),
                (array32(&point[1..33]), array32(&point[33..])),
                (array32(&rfc_x), array32(&rfc_y)),
            ],
            p: u256(&array32(&hex(FIELD_P))),
            b: u256(&array32(&hex(CURVE_B))),
            p256,
            ed,
            pkcs8,
        };
        // The vectors mean what the harness takes them to mean.
        assert!(fixture
            .p256
            .verify_es256_der(MESSAGE, &fixture.sig_der)
            .is_ok());
        assert!(fixture.p256.verify(MESSAGE, &fixture.sig_fixed).is_ok());
        assert!(fixture.p256.verify(MESSAGE, &fixture.sig_twin).is_ok());
        fixture
    })
}

// ---- DER signatures --------------------------------------------------------

/// Reads `INTEGER` in strict DER: short-form length, at least one content
/// byte, non-negative, no leading zero that is not needed for the sign, and
/// at most 32 bytes of magnitude. Returns the magnitude and the rest.
fn der_integer(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len, rest) = rest.split_first()?;
    if tag != 0x02 || len == 0 || len >= 0x80 {
        return None;
    }
    let (content, rest) = rest.split_at_checked(usize::from(len))?;
    if content[0] & 0x80 != 0 {
        return None;
    }
    let magnitude = match content {
        [0, next, ..] if next & 0x80 != 0 => &content[1..],
        [0, _, ..] => return None,
        _ => content,
    };
    (magnitude.len() <= 32).then_some((magnitude, rest))
}

/// Decodes `SEQUENCE { INTEGER r, INTEGER s }` in strict DER into the fixed
/// form `r || s`. The content of a P-256 signature is at most 70 bytes, so
/// DER allows only the short-form length.
fn reference_der(der: &[u8]) -> Option<[u8; 64]> {
    let (&tag, rest) = der.split_first()?;
    let (&len, body) = rest.split_first()?;
    if tag != 0x30 || len >= 0x80 || body.len() != usize::from(len) {
        return None;
    }
    let (r, body) = der_integer(body)?;
    let (s, body) = der_integer(body)?;
    if !body.is_empty() {
        return None;
    }
    let mut fixed = [0u8; 64];
    fixed[32 - r.len()..32].copy_from_slice(r);
    fixed[64 - s.len()..].copy_from_slice(s);
    Some(fixed)
}

/// Checks one DER signature over the test message; returns whether the
/// P-256 key accepted it.
fn check_der(der: &[u8]) -> bool {
    let f = fixture();
    assert_eq!(
        f.ed.verify_es256_der(MESSAGE, der),
        Err(SignatureError::WrongAlgorithm)
    );
    let result = f.p256.verify_es256_der(MESSAGE, der);
    if der.len() > MAX_DER {
        assert_eq!(result, Err(SignatureError::InvalidLength));
        return false;
    }
    let expected = reference_der(der).is_some_and(|fixed| f.p256.verify(MESSAGE, &fixed).is_ok());
    assert_eq!(
        result.is_ok(),
        expected,
        "DER reading differs from the strict reference"
    );
    if let Err(error) = result {
        assert_eq!(error, SignatureError::Invalid);
    }
    // The other form is refused by the other function.
    if der.len() != 64 {
        assert_eq!(
            f.p256.verify(MESSAGE, der),
            Err(SignatureError::InvalidLength)
        );
    }
    expected
}

/// How to write `(r, s)`: each field is a deviation from DER.
#[derive(Default, Clone, Copy)]
struct Spelling {
    sequence_tag: u8,
    integer_tag: u8,
    long_sequence_length: bool,
    long_integer_length: bool,
    extra_zeros_r: usize,
    extra_zeros_s: usize,
    drop_sign_byte_r: bool,
    drop_sign_byte_s: bool,
    trailing: Option<u8>,
    indefinite: bool,
}

impl Spelling {
    const DER: Self = Self {
        sequence_tag: 0x30,
        integer_tag: 0x02,
        long_sequence_length: false,
        long_integer_length: false,
        extra_zeros_r: 0,
        extra_zeros_s: 0,
        drop_sign_byte_r: false,
        drop_sign_byte_s: false,
        trailing: None,
        indefinite: false,
    };

    fn from_fuzz(bytes: &[u8]) -> Self {
        let mut spelling = Self::DER;
        let get = |i: usize| bytes.get(i).copied().unwrap_or(0);
        let flags = get(0);
        if flags & 0x01 != 0 {
            spelling.sequence_tag = get(1);
        }
        if flags & 0x02 != 0 {
            spelling.integer_tag = get(2);
        }
        spelling.long_sequence_length = flags & 0x04 != 0;
        spelling.long_integer_length = flags & 0x08 != 0;
        spelling.drop_sign_byte_r = flags & 0x10 != 0;
        spelling.drop_sign_byte_s = flags & 0x20 != 0;
        spelling.indefinite = flags & 0x40 != 0;
        if flags & 0x80 != 0 {
            spelling.trailing = Some(get(3));
        }
        spelling.extra_zeros_r = usize::from(get(4) % 3);
        spelling.extra_zeros_s = usize::from(get(5) % 3);
        spelling
    }
}

fn push_length(out: &mut Vec<u8>, len: usize, long: bool) {
    match u8::try_from(len) {
        Ok(short) if short < 0x80 && !long => out.push(short),
        Ok(byte) => out.extend_from_slice(&[0x81, byte]),
        Err(_) => {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(len).expect("small").to_be_bytes());
        }
    }
}

fn spell_integer(
    magnitude: &[u8],
    extra_zeros: usize,
    drop_sign: bool,
    spelling: &Spelling,
) -> Vec<u8> {
    let mut m = magnitude;
    while m.len() > 1 && m[0] == 0 {
        m = &m[1..];
    }
    let mut content = vec![0u8; extra_zeros];
    if m[0] & 0x80 != 0 && !drop_sign {
        content.push(0);
    }
    content.extend_from_slice(m);
    let mut out = vec![spelling.integer_tag];
    push_length(&mut out, content.len(), spelling.long_integer_length);
    out.extend_from_slice(&content);
    out
}

fn spell(fixed: &[u8], spelling: &Spelling) -> Vec<u8> {
    let mut body = spell_integer(
        &fixed[..32],
        spelling.extra_zeros_r,
        spelling.drop_sign_byte_r,
        spelling,
    );
    body.extend_from_slice(&spell_integer(
        &fixed[32..],
        spelling.extra_zeros_s,
        spelling.drop_sign_byte_s,
        spelling,
    ));
    let mut out = vec![spelling.sequence_tag];
    if spelling.indefinite {
        out.push(0x80);
        out.extend_from_slice(&body);
        out.extend_from_slice(&[0, 0]);
    } else {
        push_length(&mut out, body.len(), spelling.long_sequence_length);
        out.extend_from_slice(&body);
    }
    out.extend(spelling.trailing);
    out
}

fn der_respelled(data: &[u8]) {
    let f = fixture();
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let fixed: Vec<u8> = match pick % 3 {
        0 => f.sig_fixed.clone(),
        1 => f.sig_twin.clone(),
        _ => match rest.get(6..70) {
            Some(bytes) => bytes.to_vec(),
            None => return,
        },
    };
    let canonical = spell(&fixed, &Spelling::DER);
    let spelled = spell(&fixed, &Spelling::from_fuzz(rest));
    let fixed_ok = f.p256.verify(MESSAGE, &fixed).is_ok();
    // There is one DER encoding of (r, s): that one is accepted exactly when
    // the signature verifies, and every other spelling is refused.
    assert_eq!(check_der(&canonical), fixed_ok, "canonical DER of (r, s)");
    let accepted = check_der(&spelled);
    if spelled != canonical {
        assert!(!accepted, "a second spelling of a signature was accepted");
    }
}

// ---- Key documents ---------------------------------------------------------

/// Whether `der` is exactly one SEQUENCE with a minimal definite length:
/// short form below 128, otherwise `0x81 n` (n >= 128) or `0x82 hi lo` with
/// `hi != 0`, and a body that fills the rest of the input.
fn reference_one_sequence(der: &[u8]) -> bool {
    let [0x30, first, rest @ ..] = der else {
        return false;
    };
    let (declared, body) = match (*first, rest) {
        (len @ 0..=0x7f, body) => (usize::from(len), body),
        (0x81, [len @ 0x80..=0xff, body @ ..]) => (usize::from(*len), body),
        (0x82, [hi @ 1..=0xff, lo, body @ ..]) => (usize::from(*hi) << 8 | usize::from(*lo), body),
        _ => return false,
    };
    body.len() == declared
}

fn check_pkcs8(doc: &[u8]) {
    let es = SigningKey::from_pkcs8(SignatureAlgorithm::Es256, doc);
    let ed = SigningKey::from_pkcs8(SignatureAlgorithm::Ed25519, doc);
    assert!(
        !(es.is_ok() && ed.is_ok()),
        "one document read as both algorithms"
    );
    let framed = doc.len() <= MAX_PKCS8 && reference_one_sequence(doc);
    for (algorithm, result) in [
        (SignatureAlgorithm::Es256, es),
        (SignatureAlgorithm::Ed25519, ed),
    ] {
        let key = match result {
            Err(error) => {
                assert_eq!(error, KeyError::Pkcs8, "a refused document must say Pkcs8");
                continue;
            }
            Ok(key) => key,
        };
        assert!(
            framed,
            "a document that is not exactly one DER SEQUENCE was read"
        );
        assert_eq!(key.algorithm(), algorithm);
        let again = key.to_pkcs8().expect("an accepted key re-encodes");
        let reread = SigningKey::from_pkcs8(algorithm, &again).expect("to_pkcs8 output reads back");
        assert_eq!(reread.public_key(), key.public_key());
        assert_eq!(reread.key_id(), key.key_id());
        let signature = key.sign(doc).expect("an accepted key signs");
        key.public_key()
            .verify(doc, &signature)
            .expect("a key's signature verifies under its public key");
        if algorithm == SignatureAlgorithm::Ed25519 {
            assert_eq!(
                reread.sign(doc).expect("signs"),
                signature,
                "Ed25519 is deterministic"
            );
        }
        // Bytes after the key are refused, not ignored.
        if doc.len() < MAX_PKCS8 {
            let mut longer = doc.to_vec();
            longer.push(doc.len() as u8);
            assert_eq!(
                SigningKey::from_pkcs8(algorithm, &longer).err(),
                Some(KeyError::Pkcs8),
                "a key document with a trailing byte was read"
            );
        }
    }
}

/// The key inside a SubjectPublicKeyInfo, by the RFC 5480 and RFC 8410
/// encodings, or `None` for any other document.
fn reference_spki(der: &[u8]) -> Option<(SignatureAlgorithm, Vec<u8>)> {
    let p256 = hex(P256_SPKI_HEAD);
    let ed = hex(ED_SPKI_HEAD);
    if let Some(point) = der.strip_prefix(p256.as_slice()) {
        return (point.len() == 65).then(|| (SignatureAlgorithm::Es256, point.to_vec()));
    }
    if let Some(key) = der.strip_prefix(ed.as_slice()) {
        return (key.len() == 32).then(|| (SignatureAlgorithm::Ed25519, key.to_vec()));
    }
    None
}

fn check_spki(der: &[u8]) {
    let result = PublicKey::from_spki_der(der);
    match reference_spki(der) {
        None => assert_eq!(result.as_ref().err(), Some(&KeyError::UnsupportedSpki)),
        Some((algorithm, bytes)) => {
            assert_eq!(result, PublicKey::from_bytes(algorithm, &bytes));
        }
    }
    if let Ok(key) = &result {
        assert_eq!(
            key.to_spki_der(),
            der,
            "to_spki_der does not give the input back"
        );
        check_key_identity(key);
    }
}

/// The key identifier is the RFC 7638 thumbprint, and the JWK form reads
/// back as the same key.
fn check_key_identity(key: &PublicKey) {
    let jwk = key.to_jwk();
    assert_eq!(
        key.key_id().as_str(),
        b64url_encode(sha256(jwk.as_bytes()).as_bytes())
    );
    assert_eq!(PublicKey::from_jwk(jwk.as_bytes()).as_ref(), Ok(key));
}

// ---- Points ----------------------------------------------------------------

/// Checks one P-256 point through the three readers against the reference.
fn check_point(x: &[u8; 32], y: &[u8; 32]) {
    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(x);
    sec1.extend_from_slice(y);
    let result = PublicKey::from_bytes(SignatureAlgorithm::Es256, &sec1);
    assert_eq!(
        result.is_ok(),
        reference_on_curve(x, y),
        "the on-curve decision differs from the field arithmetic"
    );
    if let Err(error) = &result {
        assert_eq!(*error, KeyError::NotOnCurve);
    }
    let spki = [hex(P256_SPKI_HEAD), sec1.clone()].concat();
    assert_eq!(
        PublicKey::from_spki_der(&spki),
        result,
        "SPKI reader disagrees"
    );
    let jwk = format!(
        r#"{{"kty":"EC","crv":"P-256","x":"{}","y":"{}"}}"#,
        b64url_encode(x),
        b64url_encode(y)
    );
    assert_eq!(
        PublicKey::from_jwk(jwk.as_bytes()),
        result,
        "JWK reader disagrees"
    );
    if let Ok(key) = &result {
        assert_eq!(key.as_bytes(), sec1.as_slice());
        check_key_identity(key);
    }
    // One spelling per point: compressed and hybrid forms are refused.
    for (form, len) in [
        (0x02u8, 33usize),
        (0x03, 33),
        (0x06, 65),
        (0x07, 65),
        (0x00, 65),
    ] {
        let mut other = vec![form];
        other.extend_from_slice(x);
        if len == 65 {
            other.extend_from_slice(y);
        }
        let want = if len == 65 {
            KeyError::InvalidEncoding
        } else {
            KeyError::InvalidLength
        };
        assert_eq!(
            PublicKey::from_bytes(SignatureAlgorithm::Es256, &other).err(),
            Some(want)
        );
    }
}

fn points(data: &[u8]) {
    let f = fixture();
    let [pick, op, at, rest @ ..] = data else {
        return;
    };
    let (mut x, mut y) = f.points[usize::from(*pick) % f.points.len()];
    match op % 5 {
        // A known point, unchanged: on the curve.
        0 => {}
        // Its negation, (x, p - y): on the curve as well.
        1 => y = to_be(&sub(&f.p, &u256(&y)).0),
        // y plus p, wrapping at 2^256. Where it does not wrap, it is the same
        // point to arithmetic mod p but not reduced, so not the one spelling.
        2 => y = to_be(&add(&u256(&y), &f.p).0),
        3 => {
            let bit = usize::from(*at) % 512;
            let target = if bit < 256 { &mut x } else { &mut y };
            target[(bit % 256) / 8] ^= 1u8 << (bit % 8);
        }
        _ => {
            let Some(bytes) = rest.get(..64) else {
                return;
            };
            x = array32(&bytes[..32]);
            y = array32(&bytes[32..]);
        }
    }
    check_point(&x, &y);
}

/// Whether a 32-byte Ed25519 public key encodes y below 2^255 - 19 (the top
/// bit is the sign of x): y is at or above the prime exactly when bytes 1 to
/// 30 are 0xff, the last is 0x7f without its sign bit and the first is at
/// least 0xed.
fn reference_ed_canonical(key: &[u8; 32]) -> bool {
    !(key[1..31].iter().all(|&b| b == 0xff) && key[31] & 0x7f == 0x7f && key[0] >= 0xed)
}

fn ed_key(data: &[u8]) {
    let Some(bytes) = data.get(..32) else {
        return;
    };
    let mut key = array32(bytes);
    // Steer half the inputs to the edge of the field.
    if data.get(32).is_some_and(|b| b & 1 == 1) {
        key[1..31].fill(0xff);
        key[31] |= 0x7f;
    }
    let result = PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &key);
    if !reference_ed_canonical(&key) {
        assert!(result.is_err(), "a non-canonical Ed25519 key was accepted");
    }
    let spki = [hex(ED_SPKI_HEAD), key.to_vec()].concat();
    assert_eq!(PublicKey::from_spki_der(&spki), result);
    let jwk = format!(
        r#"{{"kty":"OKP","crv":"Ed25519","x":"{}"}}"#,
        b64url_encode(&key)
    );
    assert_eq!(PublicKey::from_jwk(jwk.as_bytes()), result);
    if let Ok(public) = &result {
        assert_eq!(public.as_bytes(), key.as_slice());
        check_key_identity(public);
        assert_eq!(
            public.verify_es256_der(MESSAGE, &fixture().sig_der),
            Err(SignatureError::WrongAlgorithm)
        );
    }
}

/// Applies up to eight edits to `base`; each edit is three bytes: what to
/// do, a position and a value.
fn edit(base: &[u8], ops: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    for op in ops.chunks_exact(3).take(8) {
        let (at, value) = (usize::from(op[1]), op[2]);
        match op[0] % 5 {
            0 if !out.is_empty() => {
                let i = at % out.len();
                out[i] = value;
            }
            1 => {
                let i = at % (out.len() + 1);
                out.insert(i, value);
            }
            2 if !out.is_empty() => {
                let i = at % out.len();
                out.remove(i);
            }
            3 if !out.is_empty() => {
                let i = at % out.len();
                out[i] ^= 1u8 << (value % 8);
            }
            4 => {
                let i = at % (out.len() + 1);
                out.truncate(i);
            }
            _ => {}
        }
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let pick = rest.first().copied().unwrap_or(0);
    let ops = rest.get(1..).unwrap_or(&[]);
    match mode % 9 {
        0 => {
            check_der(rest);
        }
        1 => {
            let base = if pick & 1 == 0 {
                f.sig_der.clone()
            } else {
                spell(&f.sig_twin, &Spelling::DER)
            };
            check_der(&edit(&base, ops));
        }
        2 => der_respelled(rest),
        3 => check_pkcs8(rest),
        4 => check_pkcs8(&edit(&f.pkcs8[usize::from(pick) % f.pkcs8.len()], ops)),
        5 => check_spki(rest),
        6 => check_spki(&edit(&f.spki[usize::from(pick) % f.spki.len()], ops)),
        7 => points(rest),
        _ => ed_key(rest),
    }
});
