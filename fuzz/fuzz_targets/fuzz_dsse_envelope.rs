#![no_main]
//! DSSE envelopes (tatarus-crypto `dsse`) and the WAL records and
//! statements stored in them (tatarus-wal `WalRecord`, `Statement`).
//!
//! Envelopes are read the way the product reads them, with
//! `tatarus_canon::parse_as`, bounded by the WAL's 32 KiB envelope limit and
//! the depth and node limits of the policy-bundle reader. The first byte
//! picks a mode:
//!
//! * **Parse**, the bytes or their canonical form. An envelope is read
//!   exactly when an independent reading of the JSON value says it is one:
//!   an object with exactly `payloadType`, `payload` and `signatures`, at
//!   most sixteen signature objects with exactly `keyid` and `sig`, and
//!   canonical padded standard base64 decoded by hand. What is read equals
//!   that reading, and its canonical JSON reads back as the same envelope.
//! * **Verify** an envelope assembled from fuzzed choices: payload type,
//!   payload, limit, and up to seventeen entries of known, aliased and
//!   unknown key identifiers with good, foreign, malleated and garbage
//!   signatures. `verify` must give exactly the result of a reference that
//!   follows the documented order (count, payload size and type first, with
//!   no resolver call until they pass; then one resolver call per entry) and
//!   counts each key once, whatever names or spellings it signs under. The
//!   pre-authentication encoding is checked against its definition.
//! * **Sign, then tamper**: `sign` with two keys verifies to both, and any
//!   change of the payload or its type leaves no signer.
//! * **WAL records**: `WalRecord::from_stored_bytes` accepts only canonical
//!   single-signature envelopes of a WAL payload type; an accepted record's
//!   bytes, digest and kind are those of its envelope, and canonicalising any
//!   envelope gives stored bytes that are accepted exactly when
//!   `WalRecord::from_envelope` accepts the envelope.
//! * **Statements**: `Statement::parse` accepts only the canonical spelling,
//!   so an accepted payload is its own `canonical_payload`.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tatarus_canon::{canonical_bytes_of, parse, parse_as, to_canonical_bytes, Limits, Value};
use tatarus_core::KeyId;
use tatarus_crypto::dsse::{
    self, DsseError, Envelope, EnvelopeSignature, MAX_PAYLOAD_TYPE_LEN, MAX_SIGNATURES,
};
use tatarus_crypto::{sha256, PublicKey, SignatureAlgorithm, SigningKey};
use tatarus_wal::record::MAX_ENVELOPE_BYTES;
use tatarus_wal::statement::MAX_PAYLOAD_BYTES;
use tatarus_wal::{Statement, StatementKind, WalRecord};

/// How envelopes are read: the WAL's byte limit with the depth and node
/// limits of the policy-bundle reader, the most permissive in the product.
const ENVELOPE: Limits = Limits::new(MAX_ENVELOPE_BYTES, 64, 1_000_000);
/// Room to read back a canonical form, which may be longer than its input.
const ROOMY: Limits = Limits::new(4 * MAX_ENVELOPE_BYTES, 64, 1_000_000);

// Test keys of tatarus-crypto (`sig::testkeys`), made with OpenSSL 3.0.13.
const ED_PKCS8: &str = "302e020100300506032b6570042204204f4025be90a0979289005d1fc8d34b3f9cc702f350b737f43cb7bbe592f1b55d";
const P256_PKCS8: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104206ab76ee1eed84f6e79aaa33445ab5a1f1615a3accc14cd3d4e9aba1ad36d2253a1440342000439d207f637b5cad5c3eb70e421c5a541f4092121ec3145e3dd2027a29653e6d05ca9359ee75be82f2138fb35180f42ce544cf9807d1e8041333f8ebc829e5d48";

/// The order of P-256, big-endian, for the second spelling of a signature.
const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

struct Fixture {
    ed: SigningKey,
    p256: SigningKey,
    /// A second, unrelated Ed25519 key that the resolver does not know.
    stranger: SigningKey,
    /// Identifiers the resolver maps: each key under its thumbprint, and the
    /// Ed25519 key under a second name.
    ed_id: KeyId,
    p256_id: KeyId,
    alias_id: KeyId,
    unknown_id: KeyId,
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("test vector hex"))
        .collect()
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let ed = SigningKey::from_pkcs8(SignatureAlgorithm::Ed25519, &hex(ED_PKCS8))
            .expect("Ed25519 test key");
        let p256 = SigningKey::from_pkcs8(SignatureAlgorithm::Es256, &hex(P256_PKCS8))
            .expect("P-256 test key");
        // RFC 8032 section 7.1, test 1: a fixed key nobody here trusts.
        let mut stranger_pkcs8 = hex("302e020100300506032b657004220420");
        stranger_pkcs8.extend(hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        ));
        let stranger = SigningKey::from_pkcs8(SignatureAlgorithm::Ed25519, &stranger_pkcs8)
            .expect("RFC 8032 key");
        Fixture {
            ed_id: ed.key_id(),
            p256_id: p256.key_id(),
            alias_id: KeyId::parse("alias:ed25519-test-key").expect("key id"),
            unknown_id: KeyId::parse("nobody-knows-this-key").expect("key id"),
            ed,
            p256,
            stranger,
        }
    })
}

fn resolve(id: &KeyId) -> Option<PublicKey> {
    let f = fixture();
    if *id == f.ed_id || *id == f.alias_id {
        Some(f.ed.public_key())
    } else if *id == f.p256_id {
        Some(f.p256.public_key())
    } else {
        None
    }
}

// ---- References ------------------------------------------------------------

/// Decodes padded standard base64, accepting only the spelling an encoder
/// produces. Written without the `base64` crate.
fn reference_b64(text: &str) -> Option<Vec<u8>> {
    fn sextet(c: u8) -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        }))
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let quads = bytes.len() / 4;
    let mut out = Vec::with_capacity(quads * 3);
    for (index, quad) in bytes.chunks_exact(4).enumerate() {
        let pad = quad.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && index + 1 != quads) {
            return None;
        }
        let mut bits = 0u32;
        for &c in &quad[..4 - pad] {
            bits = bits << 6 | sextet(c)?;
        }
        let [_, b0, b1, b2] = bits.to_be_bytes();
        match pad {
            0 => out.extend_from_slice(&[b0, b1, b2]),
            1 if bits & 0x3 == 0 => out.extend_from_slice(&[(bits >> 10) as u8, (bits >> 2) as u8]),
            2 if bits & 0xf == 0 => out.push((bits >> 4) as u8),
            _ => return None,
        }
    }
    Some(out)
}

/// The envelope a JSON value is, read by hand; `None` when it is not one.
fn reference_envelope(value: &Value) -> Option<Envelope> {
    let Value::Object(members) = value else {
        return None;
    };
    if members.len() != 3 {
        return None;
    }
    let payload_type = members.get("payloadType")?.as_str()?.to_owned();
    let payload = reference_b64(members.get("payload")?.as_str()?)?;
    let entries = members.get("signatures")?.as_array()?;
    if entries.len() > MAX_SIGNATURES {
        return None;
    }
    let mut signatures = Vec::with_capacity(entries.len());
    for entry in entries {
        let Value::Object(fields) = entry else {
            return None;
        };
        if fields.len() != 2 {
            return None;
        }
        let keyid = KeyId::parse(fields.get("keyid")?.as_str()?).ok()?;
        let sig = reference_b64(fields.get("sig")?.as_str()?)?;
        signatures.push(EnvelopeSignature { keyid, sig });
    }
    Some(Envelope {
        payload_type,
        payload,
        signatures,
    })
}

fn reference_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    out.extend_from_slice(payload);
    out
}

type Verdict = Result<(BTreeSet<KeyId>, usize, usize), DsseError>;

/// What `verify` must answer, by its documented order of work.
fn reference_verify(envelope: &Envelope, max_payload_len: usize) -> Verdict {
    if envelope.signatures.is_empty() {
        return Err(DsseError::NoSignatures);
    }
    if envelope.signatures.len() > MAX_SIGNATURES {
        return Err(DsseError::TooManySignatures);
    }
    if envelope.payload.len() > max_payload_len {
        return Err(DsseError::PayloadTooLarge);
    }
    if envelope.payload_type.is_empty() || envelope.payload_type.len() > MAX_PAYLOAD_TYPE_LEN {
        return Err(DsseError::PayloadType);
    }
    let message = reference_pae(&envelope.payload_type, &envelope.payload);
    let mut signers = BTreeSet::new();
    let mut keys: Vec<PublicKey> = Vec::new();
    let (mut invalid, mut unknown) = (0usize, 0usize);
    for entry in &envelope.signatures {
        match resolve(&entry.keyid) {
            None => unknown += 1,
            Some(key) if key.verify(&message, &entry.sig).is_ok() => {
                if !keys.contains(&key) {
                    keys.push(key);
                    signers.insert(entry.keyid.clone());
                }
            }
            Some(_) => invalid += 1,
        }
    }
    if signers.is_empty() {
        return Err(DsseError::NoVerifiedSignature {
            unknown_keys: unknown,
            invalid_signatures: invalid,
        });
    }
    Ok((signers, invalid, unknown))
}

/// Runs `verify` and compares it with the reference; returns the signers.
fn check_verify(envelope: &Envelope, max_payload_len: usize) -> Option<BTreeSet<KeyId>> {
    assert_eq!(
        dsse::pae(&envelope.payload_type, &envelope.payload),
        reference_pae(&envelope.payload_type, &envelope.payload)
    );
    let calls = Cell::new(0usize);
    let counting = |id: &KeyId| {
        calls.set(calls.get() + 1);
        resolve(id)
    };
    let result = dsse::verify(envelope, &counting, max_payload_len);
    let want = reference_verify(envelope, max_payload_len);
    let prechecked = matches!(
        want,
        Err(DsseError::NoSignatures
            | DsseError::TooManySignatures
            | DsseError::PayloadTooLarge
            | DsseError::PayloadType)
    );
    if prechecked {
        assert_eq!(
            calls.get(),
            0,
            "the resolver was asked before the cheap checks passed"
        );
    } else {
        assert_eq!(
            calls.get(),
            envelope.signatures.len(),
            "one resolver call per entry"
        );
    }
    match (want, result) {
        (Err(want), Err(have)) => {
            assert_eq!(want, have);
            None
        }
        (Ok((signers, invalid, unknown)), Ok(verified)) => {
            assert_eq!(*verified.signers(), signers);
            assert_eq!(verified.invalid_signatures(), invalid);
            assert_eq!(verified.unknown_keys(), unknown);
            assert_eq!(verified.payload_type(), envelope.payload_type);
            assert_eq!(verified.payload(), envelope.payload.as_slice());
            for id in &signers {
                assert!(verified.is_signed_by(id));
            }
            Some(signers)
        }
        (want, have) => panic!("verify gave {have:?}, the reference {want:?}"),
    }
}

// ---- Modes -----------------------------------------------------------------

/// Parses `bytes` as an envelope and checks the result against the
/// reference reading. Returns the envelope when it was read.
fn check_parse(bytes: &[u8]) -> Option<Envelope> {
    let parsed = parse_as::<Envelope>(bytes, &ENVELOPE);
    let want = parse(bytes, &ENVELOPE)
        .ok()
        .map(|value| reference_envelope(&value));
    let envelope = match (want, parsed) {
        (None | Some(None), Err(_)) => return None,
        (None, Ok(_)) => panic!("an envelope was read from text the strict parser refuses"),
        (Some(None), Ok(envelope)) => panic!("text of another shape was read as {envelope:?}"),
        (Some(Some(want)), Err(error)) => panic!("{want:?} was refused: {error}"),
        (Some(Some(want)), Ok(envelope)) => {
            assert_eq!(envelope, want);
            envelope
        }
    };
    let canonical = canonical_bytes_of(&envelope).expect("an envelope that was read is written");
    let again: Envelope = parse_as(&canonical, &ROOMY).expect("canonical JSON reads back");
    assert_eq!(again, envelope);
    assert_eq!(
        canonical_bytes_of(&again).expect("written again"),
        canonical,
        "canonical JSON is a fixed point"
    );
    Some(envelope)
}

fn parse_mode(data: &[u8], canonicalise: bool) {
    let bytes = if canonicalise {
        match parse(data, &ENVELOPE) {
            Ok(value) => to_canonical_bytes(&value),
            Err(_) => return,
        }
    } else {
        data.to_vec()
    };
    if let Some(envelope) = check_parse(&bytes) {
        check_verify(&envelope, MAX_ENVELOPE_BYTES);
        check_record(&bytes);
    }
}

/// `b - a`, big-endian, for `a <= b`.
fn sub_be(b: &[u8; 32], a: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = i16::from(b[i]) - i16::from(a[i]) - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = d as u8;
    }
    out
}

fn assembled(data: &[u8]) {
    let f = fixture();
    let [type_pick, limit_pick, count, rest @ ..] = data else {
        return;
    };
    let count = usize::from(*count) % (MAX_SIGNATURES + 2);
    let Some((choices, payload)) = rest.split_at_checked(2 * count) else {
        return;
    };
    let payload_type = match type_pick % 5 {
        0 => StatementKind::ALL[usize::from(type_pick / 5) % StatementKind::ALL.len()]
            .payload_type()
            .to_owned(),
        1 => "application/vnd.in-toto+json".to_owned(),
        2 => String::new(),
        3 => "t".repeat(MAX_PAYLOAD_TYPE_LEN + usize::from(type_pick / 5 % 2)),
        _ => String::from_utf8_lossy(&payload[..payload.len().min(usize::from(type_pick / 5))])
            .into_owned(),
    };
    let max_payload_len = match limit_pick % 3 {
        0 => usize::MAX,
        1 => payload.len(),
        _ => payload.len().saturating_sub(1),
    };
    let message = dsse::pae(&payload_type, payload);
    let other = dsse::pae(&payload_type, b"another payload");
    let es_sig = f.p256.sign(&message).expect("ES256 signing");
    let mut signatures = Vec::with_capacity(count);
    for choice in choices.chunks_exact(2) {
        let keyid = match choice[0] % 4 {
            0 => f.ed_id.clone(),
            1 => f.p256_id.clone(),
            2 => f.alias_id.clone(),
            _ => f.unknown_id.clone(),
        };
        let sig = match choice[1] % 7 {
            0 => f.ed.sign(&message).expect("signing"),
            1 => es_sig.clone(),
            // The second spelling of the same ES256 signature.
            2 => [
                es_sig[..32].to_vec(),
                sub_be(&P256_ORDER, &es_sig[32..]).to_vec(),
            ]
            .concat(),
            3 => f.ed.sign(&other).expect("signing"),
            4 => f.stranger.sign(&message).expect("signing"),
            5 => Vec::new(),
            _ => sha256(choice).as_bytes().repeat(2),
        };
        signatures.push(EnvelopeSignature { keyid, sig });
    }
    let envelope = Envelope {
        payload_type,
        payload: payload.to_vec(),
        signatures,
    };
    check_verify(&envelope, max_payload_len);
    // The JSON form reads back as the same envelope, unless it has more
    // entries than a reader holds.
    if let Ok(bytes) = canonical_bytes_of(&envelope) {
        if bytes.len() <= MAX_ENVELOPE_BYTES {
            let read = check_parse(&bytes);
            if envelope.signatures.len() > MAX_SIGNATURES {
                assert!(read.is_none(), "an envelope with too many entries was read");
            } else {
                assert_eq!(
                    read.as_ref(),
                    Some(&envelope),
                    "a canonical envelope reads back"
                );
            }
        }
    }
}

fn sign_then_tamper(data: &[u8]) {
    let f = fixture();
    let [type_len, op, at, rest @ ..] = data else {
        return;
    };
    let type_len = usize::from(*type_len).min(rest.len());
    let (type_bytes, payload) = rest.split_at(type_len);
    let payload_type = String::from_utf8_lossy(type_bytes).into_owned();
    let envelope = match dsse::sign(&payload_type, payload, &[&f.ed, &f.p256]) {
        Err(DsseError::PayloadType) => {
            assert!(payload_type.is_empty() || payload_type.len() > MAX_PAYLOAD_TYPE_LEN);
            return;
        }
        Err(other) => panic!("signing failed: {other:?}"),
        Ok(envelope) => envelope,
    };
    assert_eq!(envelope.signatures.len(), 2);
    let both: BTreeSet<KeyId> = [f.ed_id.clone(), f.p256_id.clone()].into();
    assert_eq!(check_verify(&envelope, usize::MAX), Some(both));

    let mut tampered = envelope.clone();
    match op % 3 {
        0 if !tampered.payload.is_empty() => {
            let i = usize::from(*at) % tampered.payload.len();
            tampered.payload[i] ^= 1u8 << (at % 8);
        }
        0 | 1 => tampered.payload.push(*at),
        _ => tampered.payload_type.push(char::from(*at)),
    }
    let verdict = check_verify(&tampered, usize::MAX);
    assert!(
        verdict.is_none(),
        "a signature verified over a changed payload or type"
    );
}

fn check_record(bytes: &[u8]) {
    if let Ok(record) = WalRecord::from_stored_bytes(bytes) {
        assert_eq!(record.canonical_bytes(), bytes);
        assert_eq!(record.digest(), sha256(bytes));
        let envelope = record.envelope();
        assert_eq!(envelope.signatures.len(), 1);
        assert!(envelope.payload.len() <= MAX_PAYLOAD_BYTES);
        assert_eq!(
            StatementKind::from_payload_type(&envelope.payload_type),
            Some(record.kind())
        );
        assert_eq!(record.claimed_key_id(), Some(&envelope.signatures[0].keyid));
        assert_eq!(
            canonical_bytes_of(envelope).expect("written").as_slice(),
            bytes
        );
        let again = WalRecord::from_envelope(envelope.clone()).expect("its envelope is a record");
        assert_eq!(again.digest(), record.digest());
        assert_eq!(
            parse_as::<Envelope>(bytes, &ENVELOPE).ok().as_ref(),
            Some(envelope)
        );
    }
    // Any envelope, written canonically, is a stored record exactly when it
    // is a record.
    if let Ok(envelope) = parse_as::<Envelope>(bytes, &ENVELOPE) {
        let direct = WalRecord::from_envelope(envelope.clone());
        let canonical = canonical_bytes_of(&envelope).expect("written");
        let stored = WalRecord::from_stored_bytes(&canonical);
        match (direct, stored) {
            (Ok(direct), Ok(stored)) => {
                assert_eq!(direct.digest(), stored.digest());
                assert_eq!(direct.canonical_bytes(), canonical.as_slice());
            }
            (Err(_), Err(_)) => {}
            (direct, stored) => panic!(
                "from_envelope {:?} but from_stored_bytes {:?}",
                direct.map(|r| r.digest()),
                stored.map(|r| r.digest())
            ),
        }
    }
}

fn record_mode(data: &[u8], canonicalise: bool) {
    if canonicalise {
        if let Ok(value) = parse(data, &ENVELOPE) {
            check_record(&to_canonical_bytes(&value));
        }
    } else {
        check_record(data);
    }
}

fn statement_mode(data: &[u8]) {
    let Some((&pick, payload)) = data.split_first() else {
        return;
    };
    let kind = StatementKind::ALL[usize::from(pick) % StatementKind::ALL.len()];
    let canonical = parse(payload, &Limits::new(MAX_PAYLOAD_BYTES, 8, 4096))
        .ok()
        .map(|value| to_canonical_bytes(&value));
    for bytes in [Some(payload.to_vec()), canonical].into_iter().flatten() {
        if let Ok(statement) = Statement::parse(kind, &bytes) {
            assert_eq!(statement.kind(), kind);
            assert_eq!(
                statement.canonical_payload().as_deref(),
                Ok(bytes.as_slice()),
                "an accepted statement is not its own canonical payload"
            );
            let record = WalRecord::sign(&statement, &fixture().ed).expect("a statement signs");
            let stored = WalRecord::from_stored_bytes(record.canonical_bytes())
                .expect("a signed record reads back");
            assert_eq!(stored.digest(), record.digest());
            assert_eq!(stored.envelope().payload, bytes);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 7 {
        0 => parse_mode(rest, false),
        1 => parse_mode(rest, true),
        2 => assembled(rest),
        3 => sign_then_tamper(rest),
        4 => record_mode(rest, false),
        5 => record_mode(rest, true),
        _ => statement_mode(rest),
    }
});
