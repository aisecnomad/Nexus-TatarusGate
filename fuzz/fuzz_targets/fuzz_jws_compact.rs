#![no_main]
//! JWS compact tokens, the pinned verifiers and the JWK readers
//! (tatarus-crypto `jws`, `sig::jwk`, `rsa`).
//!
//! Tokens are bounded by 16 KiB, the largest limit any caller passes to
//! `split_compact` (edge-auth access tokens, federation and IdP events), and
//! JWKs by the readers' own 16 KiB. The first byte picks a mode:
//!
//! * **Raw token.** The rest is the token text. `split_compact` must classify
//!   it exactly as an independent reference does (length, then segment count,
//!   then empty segment, then canonical unpadded base64url, decoded here by
//!   hand), its parts must re-encode to the token byte for byte, and the
//!   length limit must hold at exactly the token's length.
//! * **Mutated token.** Edits applied to valid tokens (the RFC 7515 ES256
//!   and RFC 8037 Ed25519 examples, the RS256 vectors made with OpenSSL, and
//!   a token signed here), then the raw-token checks.
//! * **Sign, then verify.** A fuzzed header (often a template with edits) and
//!   payload are signed with Ed25519 and ES256 test keys.
//! * **JWK.** The bytes, or edits of known JWKs, are read by
//!   `PublicKey::from_jwk` and `RsaPublicKey::from_jwk`.
//!
//! Every split token is verified under every test key. Verification must
//! never accept what the key's own signature check refuses, and once the
//! signature checks out, the header decision (accept, `Header`,
//! `AlgMismatch`, `Critical`) must equal an independent reading of the
//! header with `tatarus-canon`'s strict parser, whenever that parser accepts
//! the header. A verified token's digests must be what the documentation
//! promises: both ES256 spellings share `signed_digest` and `token_digest`,
//! and two keys that sign the same bytes share `signed_digest` but not
//! `token_digest`. Any edit of a signed token must be refused, either when it
//! is split or when it is verified.
//!
//! An accepted JWK must survive `to_jwk` → `from_jwk`, its key identifier
//! must be the RFC 7638 thumbprint of that text, and its members, read with
//! the strict parser and a hand-written base64url decoder, must be the key's
//! bytes. A JWK that the strict reading finds well formed must be accepted
//! exactly when `PublicKey::from_bytes` accepts the key inside it.

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tatarus_canon::{parse, to_canonical_bytes, Limits, Object, Value};
use tatarus_crypto::jws::{
    sign_compact, split_compact, verify_compact_pinned, verify_compact_rs256_pinned, CompactParts,
    JwsError, VerifiedCompact,
};
use tatarus_crypto::{
    b64url_encode, sha256, JwkError, KeyError, PublicKey, RsaPublicKey, SignatureAlgorithm,
    SignatureError, SigningKey,
};

/// The largest `max_len` any caller passes to `split_compact`.
const MAX_TOKEN: usize = 16 * 1024;
/// The readers' own JWK limit.
const MAX_JWK: usize = 16 * 1024;
/// The most header parameters the pinned verifiers read.
const MAX_HEADER_PARAMS: usize = 32;

/// Limits for reading a header or a JWK independently. The strict parser
/// refuses more than the verifier's own reader, never less, so where it
/// accepts, the two must agree.
const STRICT: Limits = Limits::new(MAX_JWK, Limits::MAX_DEPTH, 1_000_000);

// Test keys of tatarus-crypto (`sig::testkeys`), made with OpenSSL 3.0.13.
const ED_PKCS8: &str = "302e020100300506032b6570042204204f4025be90a0979289005d1fc8d34b3f9cc702f350b737f43cb7bbe592f1b55d";
const P256_PKCS8: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104206ab76ee1eed84f6e79aaa33445ab5a1f1615a3accc14cd3d4e9aba1ad36d2253a1440342000439d207f637b5cad5c3eb70e421c5a541f4092121ec3145e3dd2027a29653e6d05ca9359ee75be82f2138fb35180f42ce544cf9807d1e8041333f8ebc829e5d48";

// RFC 7515 appendix A.3 and RFC 8037 appendix A.4: keys and tokens. The
// tokens are kept as their three segments and joined at run time, so that
// secret scanners do not take them for credentials.
const RFC7515_JWK: &str = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
const RFC7515_SEGMENTS: [&str; 3] = [
    "eyJhbGciOiJFUzI1NiJ9",
    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
    "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
];
const RFC8037_JWK: &str =
    r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
const RFC8037_SEGMENTS: [&str; 3] = [
    "eyJhbGciOiJFZERTQSJ9",
    "RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc",
    "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
];

/// RS256 keys and tokens made with Python `cryptography` on OpenSSL, as
/// tatarus-crypto's own tests read them.
const RS256_VECTORS: &str =
    include_str!("../../crates/tatarus-crypto/tests/fixtures/rs256/vectors.json");

/// The order of P-256, big-endian.
const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// Headers the sign-then-verify mode starts from before its edits.
const HEADERS: [&str; 10] = [
    r#"{"alg":"EdDSA"}"#,
    r#"{"alg":"Ed25519","typ":"JWT"}"#,
    r#"{"alg":"ES256","kid":"k1"}"#,
    r#"{"alg":"EdDSA","crit":["exp"]}"#,
    r#"{"alg":"EdDSA","b64":false}"#,
    r#"{"alg":"EdDSA","b64":true}"#,
    r#"{"alg":"EdDSA","alg":"none"}"#,
    r#"{"alg":"ES256"}"#,
    r#"{"alg":["ES256"]}"#,
    r#"{"alg":"RS256","x":{"y":[1,2.5,null]}}"#,
];

struct Fixture {
    ed: SigningKey,
    p256: SigningKey,
    /// Every public key a token is verified under.
    keys: Vec<PublicKey>,
    rsa: Vec<RsaPublicKey>,
    /// Valid tokens and near misses that the mutation mode edits.
    tokens: Vec<String>,
    /// JWK texts that the JWK mode edits.
    jwks: Vec<Vec<u8>>,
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
        let rfc7515 = PublicKey::from_jwk(RFC7515_JWK.as_bytes()).expect("RFC 7515 key");
        let rfc8037 = PublicKey::from_jwk(RFC8037_JWK.as_bytes()).expect("RFC 8037 key");
        let rfc7515_token = RFC7515_SEGMENTS.join(".");
        let rfc8037_token = RFC8037_SEGMENTS.join(".");

        // The examples verify under their keys; this proves the harness reads
        // them as the specifications mean them.
        let parts = split_compact(&rfc7515_token, MAX_TOKEN).expect("RFC 7515 token splits");
        verify_compact_pinned(&parts, &rfc7515).expect("RFC 7515 token verifies");
        let parts = split_compact(&rfc8037_token, MAX_TOKEN).expect("RFC 8037 token splits");
        verify_compact_pinned(&parts, &rfc8037).expect("RFC 8037 token verifies");

        let mut jwks = vec![
            RFC7515_JWK.as_bytes().to_vec(),
            RFC8037_JWK.as_bytes().to_vec(),
            ed.public_key().to_jwk().into_bytes(),
            p256.public_key().to_jwk().into_bytes(),
            br#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","alg":"ES256","use":"sig","kid":"k"}"#.to_vec(),
        ];

        let vectors = parse(RS256_VECTORS.as_bytes(), &Limits::new(1 << 20, 16, 100_000))
            .expect("RS256 vectors parse");
        let mut rsa = Vec::new();
        let mut rsa_by_name = Vec::new();
        let Some(Value::Object(keys)) = vectors.get("keys") else {
            panic!("RS256 vectors have keys");
        };
        for (name, entry) in keys.iter() {
            let jwk = to_canonical_bytes(entry.get("jwk").expect("RS256 key has a JWK"));
            let key = RsaPublicKey::from_jwk(&jwk).expect("RS256 vector key is accepted");
            jwks.push(jwk);
            rsa_by_name.push((name.to_owned(), key.clone()));
            rsa.push(key);
        }
        for entry in vectors
            .get("refused_keys")
            .and_then(Value::as_array)
            .expect("RS256 refused keys")
        {
            let jwk = to_canonical_bytes(entry.get("jwk").expect("refused key has a JWK"));
            assert!(RsaPublicKey::from_jwk(&jwk).is_err(), "a refused vector key was accepted");
            jwks.push(jwk);
        }

        let mut tokens = vec![rfc7515_token, rfc8037_token];
        for entry in vectors
            .get("tokens")
            .and_then(Value::as_array)
            .expect("RS256 tokens")
        {
            let jws = entry.get("jws").expect("RS256 token has segments");
            let segment = |name: &str| {
                jws.get(name)
                    .and_then(Value::as_str)
                    .expect("RS256 token segment")
                    .to_owned()
            };
            let token = [segment("protected"), segment("payload"), segment("signature")].join(".");
            let key_name = entry
                .get("verify_with")
                .and_then(Value::as_str)
                .expect("RS256 token names its key");
            let key = &rsa_by_name
                .iter()
                .find(|(name, _)| name == key_name)
                .expect("RS256 token's key is among the keys")
                .1;
            let parts = split_compact(&token, MAX_TOKEN).expect("RS256 vector splits");
            let outcome = match verify_compact_rs256_pinned(&parts, key) {
                Ok(_) => "ok",
                Err(JwsError::Signature(_)) => "signature",
                Err(JwsError::AlgMismatch) => "alg_mismatch",
                Err(JwsError::Critical) => "critical",
                Err(JwsError::Header) => "header",
                Err(_) => "other",
            };
            assert_eq!(
                Some(outcome),
                entry.get("expect").and_then(Value::as_str),
                "RS256 vector outcome"
            );
            tokens.push(token);
        }
        let own = sign_compact(br#"{"alg":"EdDSA","typ":"JWT"}"#, b"{\"sub\":\"fuzz\"}", &ed)
            .expect("signing with the test key");
        tokens.push(own);

        Fixture {
            keys: vec![ed.public_key(), p256.public_key(), rfc7515, rfc8037],
            ed,
            p256,
            rsa,
            tokens,
            jwks,
        }
    })
}

// ---- References ------------------------------------------------------------

/// Decodes unpadded base64url, accepting only the spelling an encoder
/// produces: the URL-safe alphabet, no padding, no impossible length and no
/// set bits after the last whole byte. Written without the `base64` crate.
fn reference_b64url(text: &str) -> Option<Vec<u8>> {
    fn sextet(c: u8) -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        }))
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 2);
    for chunk in text.as_bytes().chunks(4) {
        let mut bits = 0u32;
        for &c in chunk {
            bits = bits << 6 | sextet(c)?;
        }
        let [_, b0, b1, b2] = bits.to_be_bytes();
        match chunk.len() {
            4 => out.extend_from_slice(&[b0, b1, b2]),
            // 18 bits: two bytes and two bits that must be zero.
            3 if bits & 0x3 == 0 => out.extend_from_slice(&[(bits >> 10) as u8, (bits >> 2) as u8]),
            // 12 bits: one byte and four bits that must be zero.
            2 if bits & 0xf == 0 => out.push((bits >> 4) as u8),
            _ => return None,
        }
    }
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Split {
    TooLong,
    SegmentCount,
    EmptySegment,
    Encoding,
}

/// What `split_compact` must answer, worked out independently.
fn reference_split(token: &str, max_len: usize) -> Result<[Vec<u8>; 3], Split> {
    if token.len() > max_len {
        return Err(Split::TooLong);
    }
    let segments: Vec<&str> = token.split('.').collect();
    let [header, payload, signature] = segments[..] else {
        return Err(Split::SegmentCount);
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(Split::EmptySegment);
    }
    match (
        reference_b64url(header),
        reference_b64url(payload),
        reference_b64url(signature),
    ) {
        (Some(h), Some(p), Some(s)) => Ok([h, p, s]),
        _ => Err(Split::Encoding),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    Accept,
    Header,
    AlgMismatch,
    Critical,
}

/// The header rule of the pinned verifiers, read with the strict parser.
/// `None` when that parser refuses the header: it refuses more than the
/// verifier's reader (duplicates at any depth, numbers a double cannot hold
/// exactly), so there is then nothing to compare.
fn reference_header(header: &[u8], names: &[&str]) -> Option<Header> {
    let value = parse(header, &STRICT).ok()?;
    let Value::Object(members) = value else {
        return Some(Header::Header);
    };
    if members.len() > MAX_HEADER_PARAMS {
        return Some(Header::Header);
    }
    let b64 = members.get("b64");
    if b64.is_some_and(|v| v.as_bool().is_none()) {
        return Some(Header::Header);
    }
    if members.contains_key("crit") || b64.and_then(Value::as_bool) == Some(false) {
        return Some(Header::Critical);
    }
    match members.get("alg").and_then(Value::as_str) {
        Some(name) if names.contains(&name) => Some(Header::Accept),
        _ => Some(Header::AlgMismatch),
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

/// Applies up to eight edits to `base`. Each edit is four bytes: what to do,
/// a two-byte position and a value.
fn edit(base: &[u8], ops: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    for op in ops.chunks_exact(4).take(8) {
        let at = usize::from(u16::from_be_bytes([op[1], op[2]]));
        let value = op[3];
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

// ---- Checks ----------------------------------------------------------------

/// Splits `token` and checks the parts against the reference; returns the
/// parts when the token split.
fn check_split(token: &str) -> Option<CompactParts> {
    let expected = reference_split(token, MAX_TOKEN);
    let got = split_compact(token, MAX_TOKEN);
    let parts = match (expected, got) {
        (Err(want), Err(error)) => {
            let have = match error {
                JwsError::TooLong => Split::TooLong,
                JwsError::SegmentCount => Split::SegmentCount,
                JwsError::EmptySegment => Split::EmptySegment,
                JwsError::Encoding => Split::Encoding,
                other => panic!("split_compact returned a verification error: {other:?}"),
            };
            assert_eq!(want, have, "split_compact refused for another reason");
            return None;
        }
        (Err(want), Ok(_)) => {
            panic!("split_compact accepted a token the reference refuses ({want:?})")
        }
        (Ok(_), Err(error)) => panic!("split_compact refused a canonical token: {error:?}"),
        (Ok([header, payload, signature]), Ok(parts)) => {
            assert_eq!(parts.unverified_header(), header.as_slice());
            assert_eq!(parts.unverified_payload(), payload.as_slice());
            assert_eq!(parts.signature(), signature.as_slice());
            parts
        }
    };
    // One spelling: the parts encode back to the token, byte for byte, and
    // the signed bytes are the token up to its last dot.
    let again = [
        b64url_encode(parts.unverified_header()),
        b64url_encode(parts.unverified_payload()),
        b64url_encode(parts.signature()),
    ]
    .join(".");
    assert_eq!(again, token, "a split token does not re-encode to itself");
    let last_dot = token.rfind('.').expect("a split token has dots");
    assert_eq!(parts.signing_input(), &token.as_bytes()[..last_dot]);
    // The limit is inclusive and is checked first.
    assert!(split_compact(token, token.len()).is_ok());
    assert!(matches!(
        split_compact(token, token.len() - 1),
        Err(JwsError::TooLong)
    ));
    Some(parts)
}

fn header_outcome(result: &Result<VerifiedCompact<'_>, JwsError>) -> Header {
    match result {
        Ok(_) => Header::Accept,
        Err(JwsError::Header) => Header::Header,
        Err(JwsError::AlgMismatch) => Header::AlgMismatch,
        Err(JwsError::Critical) => Header::Critical,
        Err(other) => panic!("a verified signature gave an unexpected error: {other:?}"),
    }
}

/// The checks shared by both pinned verifiers, given what the key's own
/// signature check said.
fn check_pinned(
    parts: &CompactParts,
    signature: Result<(), SignatureError>,
    result: &Result<VerifiedCompact<'_>, JwsError>,
    names: &[&str],
) {
    match (signature, result) {
        (Err(want), Err(JwsError::Signature(have))) => {
            assert_eq!(want, *have, "signature error changed on the way");
        }
        (Err(want), other) => {
            panic!("a signature the key refuses ({want:?}) was not refused as one: {other:?}")
        }
        (Ok(()), result) => {
            let have = header_outcome(result);
            if let Some(want) = reference_header(parts.unverified_header(), names) {
                assert_eq!(
                    want, have,
                    "header decision differs from the strict reading"
                );
            }
            if let Ok(verified) = result {
                assert_eq!(verified.header(), parts.unverified_header());
                assert_eq!(verified.payload(), parts.unverified_payload());
                assert_eq!(verified.signed_digest(), sha256(parts.signing_input()));
            }
        }
    }
}

fn check_verify(parts: &CompactParts, key: &PublicKey) -> bool {
    let names: &[&str] = match key.algorithm() {
        SignatureAlgorithm::Es256 => &["ES256"],
        SignatureAlgorithm::Ed25519 => &["EdDSA", "Ed25519"],
    };
    let result = verify_compact_pinned(parts, key);
    check_pinned(
        parts,
        key.verify(parts.signing_input(), parts.signature()),
        &result,
        names,
    );
    if let Ok(verified) = &result {
        assert_eq!(*verified.key_id(), key.key_id());
    }
    result.is_ok()
}

fn check_verify_rsa(parts: &CompactParts, key: &RsaPublicKey) -> bool {
    let result = verify_compact_rs256_pinned(parts, key);
    check_pinned(
        parts,
        key.verify(parts.signing_input(), parts.signature()),
        &result,
        &["RS256"],
    );
    if let Ok(verified) = &result {
        assert_eq!(*verified.key_id(), key.key_id());
    }
    result.is_ok()
}

/// Splits and verifies `token` under every key; returns whether any key
/// accepted it.
fn check_token(token: &str, rsa_pick: u8) -> bool {
    let fixture = fixture();
    let Some(parts) = check_split(token) else {
        return false;
    };
    let mut accepted = false;
    for key in &fixture.keys {
        accepted |= check_verify(&parts, key);
    }
    // RSA verification is the slow part: one key per input.
    if let Some(key) = fixture.rsa.get(usize::from(rsa_pick) % fixture.rsa.len()) {
        accepted |= check_verify_rsa(&parts, key);
    }
    accepted
}

// ---- Modes -----------------------------------------------------------------

fn raw_token(data: &[u8]) {
    let Ok(token) = std::str::from_utf8(data) else {
        return;
    };
    check_token(token, data.first().copied().unwrap_or(0));
}

fn mutated_token(data: &[u8]) {
    let fixture = fixture();
    let Some((&pick, ops)) = data.split_first() else {
        return;
    };
    let base = &fixture.tokens[usize::from(pick) % fixture.tokens.len()];
    let edited = edit(base.as_bytes(), ops);
    let Ok(token) = String::from_utf8(edited) else {
        return;
    };
    let accepted = check_token(&token, pick);
    // An edited token is a different token. One that still splits must not
    // verify: no signature here is malleable by a byte edit (the second ES256
    // spelling differs in half the signature).
    if token != *base && accepted {
        let original = split_compact(base, MAX_TOKEN).expect("seed token splits");
        let edited = split_compact(&token, MAX_TOKEN).expect("accepted token splits");
        assert!(
            original.signing_input() == edited.signing_input()
                && original.signature() == edited.signature(),
            "an edited token verified"
        );
    }
}

fn sign_then_verify(data: &[u8]) {
    let fixture = fixture();
    let [select, header_len, flip_hi, flip_lo, rest @ ..] = data else {
        return;
    };
    let header_len = usize::from(*header_len).min(rest.len());
    let (header_part, payload) = rest.split_at(header_len);
    // Half the inputs start from a header template and edit it; the rest use
    // their bytes as the header.
    let header = if select & 1 == 0 {
        edit(
            HEADERS[usize::from(select >> 1) % HEADERS.len()].as_bytes(),
            header_part,
        )
    } else {
        header_part.to_vec()
    };

    let ed_token = match sign_compact(&header, payload, &fixture.ed) {
        Err(JwsError::EmptySegment) => {
            assert!(header.is_empty() || payload.is_empty());
            return;
        }
        Err(other) => panic!("signing failed: {other:?}"),
        Ok(token) => token,
    };
    assert!(!header.is_empty() && !payload.is_empty());
    if ed_token.len() > MAX_TOKEN {
        return;
    }
    let es_token = sign_compact(&header, payload, &fixture.p256).expect("ES256 signing");

    let ed_parts = check_split(&ed_token).expect("a signed token splits");
    assert_eq!(ed_parts.unverified_header(), header.as_slice());
    assert_eq!(ed_parts.unverified_payload(), payload);
    let ed_key = fixture.ed.public_key();
    let p256_key = fixture.p256.public_key();
    let ed_result = verify_compact_pinned(&ed_parts, &ed_key);
    check_verify(&ed_parts, &ed_key);
    // The signature is right, so only the header can refuse it.
    assert!(!matches!(ed_result, Err(JwsError::Signature(_))));
    // Under every other key the signature is wrong.
    for key in fixture.keys.iter().filter(|key| **key != ed_key) {
        assert!(matches!(
            verify_compact_pinned(&ed_parts, key),
            Err(JwsError::Signature(_))
        ));
    }

    if es_token.len() <= MAX_TOKEN {
        let es_parts = check_split(&es_token).expect("a signed token splits");
        assert_eq!(es_parts.signing_input(), ed_parts.signing_input());
        let es_result = verify_compact_pinned(&es_parts, &p256_key);
        check_verify(&es_parts, &p256_key);
        assert!(!matches!(es_result, Err(JwsError::Signature(_))));

        // The second spelling of the ES256 signature, (r, n - s), verifies,
        // and identifies the same token.
        let sig = es_parts.signature();
        let mut twin_sig = sig[..32].to_vec();
        twin_sig.extend_from_slice(&sub_be(&P256_ORDER, &sig[32..]));
        let signing_input =
            std::str::from_utf8(es_parts.signing_input()).expect("the signing input is ASCII");
        let twin = format!("{signing_input}.{}", b64url_encode(&twin_sig));
        assert_ne!(twin, es_token);
        let twin_parts = check_split(&twin).expect("the twin token splits");
        let twin_result = verify_compact_pinned(&twin_parts, &p256_key);
        assert_eq!(
            header_outcome(&twin_result),
            header_outcome(&es_result),
            "the two ES256 spellings were decided differently"
        );
        if let (Ok(a), Ok(b)) = (&es_result, &twin_result) {
            assert_eq!(a.signed_digest(), b.signed_digest());
            assert_eq!(a.token_digest(), b.token_digest());
        }
        // Two keys over the same bytes: one signed digest, two identities.
        if let (Ok(ed), Ok(es)) = (&ed_result, &es_result) {
            assert_eq!(ed.signed_digest(), es.signed_digest());
            assert_ne!(ed.token_digest(), es.token_digest());
        }
    }

    // Flip one bit of the token, keeping it ASCII. Whatever the flip hit, the
    // result must not verify under the key that signed the original.
    let position = usize::from(u16::from_be_bytes([*flip_hi, *flip_lo])) % ed_token.len();
    let mut flipped = ed_token.clone().into_bytes();
    flipped[position] ^= 1u8 << (flip_lo % 7);
    let flipped = String::from_utf8(flipped).expect("a low-bit flip keeps ASCII");
    if let Some(parts) = check_split(&flipped) {
        assert!(
            verify_compact_pinned(&parts, &ed_key).is_err(),
            "a token with a flipped bit verified"
        );
    }
}

/// Strict reading of a JWK for comparison. `None` when the strict parser
/// refuses the text or the text is not a JWK this crate could accept.
fn reference_jwk(json: &[u8]) -> Option<(SignatureAlgorithm, Vec<u8>)> {
    let Value::Object(members) = parse(json, &STRICT).ok()? else {
        return None;
    };
    for private in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        if members.contains_key(private) {
            return None;
        }
    }
    // A named member must be a string when it is present.
    fn text<'a>(members: &'a Object, name: &str) -> Option<Option<&'a str>> {
        match members.get(name) {
            None => Some(None),
            Some(Value::String(s)) => Some(Some(s.as_str())),
            Some(_) => None,
        }
    }
    let (kty, crv, x, y, alg, usage) = (
        text(&members, "kty")?,
        text(&members, "crv")?,
        text(&members, "x")?,
        text(&members, "y")?,
        text(&members, "alg")?,
        text(&members, "use")?,
    );
    if usage.is_some_and(|u| u != "sig") {
        return None;
    }
    let coordinate = |t: Option<&str>| -> Option<Vec<u8>> {
        let bytes = reference_b64url(t?)?;
        (bytes.len() == 32).then_some(bytes)
    };
    match (kty?, crv?) {
        ("EC", "P-256") if alg.is_none_or(|a| a == "ES256") => {
            let mut sec1 = vec![0x04];
            sec1.extend_from_slice(&coordinate(x)?);
            sec1.extend_from_slice(&coordinate(y)?);
            Some((SignatureAlgorithm::Es256, sec1))
        }
        ("OKP", "Ed25519") if alg.is_none_or(|a| a == "EdDSA" || a == "Ed25519") && y.is_none() => {
            Some((SignatureAlgorithm::Ed25519, coordinate(x)?))
        }
        _ => None,
    }
}

fn check_jwk(json: &[u8]) {
    let ec = PublicKey::from_jwk(json);
    let rsa = RsaPublicKey::from_jwk(json);
    assert!(
        !(ec.is_ok() && rsa.is_ok()),
        "one JWK read as two key types"
    );
    if json.len() > MAX_JWK {
        assert!(matches!(ec, Err(KeyError::Jwk(JwkError::Syntax))));
        assert!(matches!(rsa, Err(KeyError::Jwk(JwkError::Syntax))));
        return;
    }

    if let Ok(key) = &ec {
        let canonical = key.to_jwk();
        let again = PublicKey::from_jwk(canonical.as_bytes()).expect("to_jwk output is read back");
        assert_eq!(again, *key);
        assert_eq!(
            key.key_id().as_str(),
            b64url_encode(sha256(canonical.as_bytes()).as_bytes()),
            "the key identifier is not the RFC 7638 thumbprint"
        );
        assert_eq!(
            PublicKey::from_bytes(key.algorithm(), key.as_bytes()).as_ref(),
            Ok(key)
        );
    }
    match (reference_jwk(json), &ec) {
        (Some((algorithm, bytes)), result) => {
            let direct = PublicKey::from_bytes(algorithm, &bytes);
            match (direct, result) {
                (Ok(want), Ok(have)) => assert_eq!(want, *have),
                (Err(_), Err(_)) => {}
                (want, have) => panic!(
                    "JWK reading differs from the strict reading: {:?} vs {:?}",
                    want.map(|k| k.key_id()),
                    have.as_ref().map(PublicKey::key_id)
                ),
            }
        }
        (None, Ok(key)) => {
            // Accepted although the strict reading found no key: only text
            // the strict parser refuses outright can do that.
            assert!(
                parse(json, &STRICT).is_err(),
                "a JWK was accepted that the strict reading refuses: {key:?}"
            );
        }
        (None, Err(_)) => {}
    }

    if let Ok(key) = &rsa {
        assert!((2048..=4096).contains(&key.modulus_bits()));
        let canonical = key.to_jwk();
        let again =
            RsaPublicKey::from_jwk(canonical.as_bytes()).expect("to_jwk output is read back");
        assert_eq!(again, *key);
        assert_eq!(again.key_id(), key.key_id());
        assert_eq!(
            key.key_id().as_str(),
            b64url_encode(sha256(canonical.as_bytes()).as_bytes())
        );
        if let Ok(Value::Object(members)) = parse(json, &STRICT) {
            assert_eq!(members.get("kty").and_then(Value::as_str), Some("RSA"));
            let n = members
                .get("n")
                .and_then(Value::as_str)
                .expect("n is a string");
            assert_eq!(reference_b64url(n).as_deref(), Some(key.modulus()));
            let e = members
                .get("e")
                .and_then(Value::as_str)
                .expect("e is a string");
            assert_eq!(reference_b64url(e).as_deref(), Some(&[1u8, 0, 1][..]));
            for absent in ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "crv", "x", "y"] {
                assert!(
                    !members.contains_key(absent),
                    "RSA JWK with {absent} accepted"
                );
            }
        }
    }
}

fn jwk_edit(data: &[u8]) {
    let fixture = fixture();
    let Some((&pick, ops)) = data.split_first() else {
        return;
    };
    let base = &fixture.jwks[usize::from(pick) % fixture.jwks.len()];
    check_jwk(&edit(base, ops));
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 5 {
        0 => raw_token(rest),
        1 => mutated_token(rest),
        2 => sign_then_verify(rest),
        3 => check_jwk(rest),
        _ => jwk_edit(rest),
    }
});
