//! Properties over many inputs: nothing forged or altered is admitted,
//! nothing panics, and the time checks match a model of RFC 9068's rules.

use std::sync::OnceLock;

use proptest::prelude::*;
use serde_json::json;
use tatarus_core::UnixMillis;
use tatarus_edge_auth::{EdgeRequest, MemoryProofReplay, TokenRefusal, verify_access_token};

use crate::common::*;

fn token() -> &'static String {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(|| okta_token(&claims(OKTA)))
}

fn shared_gate() -> &'static MemoryGate {
    static GATE: OnceLock<MemoryGate> = OnceLock::new();
    GATE.get_or_init(gate)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Changing any one byte of a valid token (to any other byte) makes it
    /// refused: a changed segment fails to decode, or the signature fails,
    /// or the header or claims no longer parse.
    #[test]
    fn an_altered_token_is_never_admitted(index in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let original = token().as_bytes();
        let at = index.index(original.len());
        prop_assume!(original[at] != byte);
        let mut altered = original.to_vec();
        altered[at] = byte;
        let header = [b"Bearer ".as_slice(), &altered].concat();
        let authorization = [header.as_slice()];
        let request = EdgeRequest { method: "POST", authorization: &authorization, dpop: &[] };
        let admitted = shared_gate().admit(&open_route(), &request, now()).is_ok();
        prop_assert!(!admitted);
    }

    /// Arbitrary header values never panic and are never admitted.
    #[test]
    fn arbitrary_headers_are_refused(
        authorization in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..64), 0..3),
        dpop in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..64), 0..3),
        method in "[A-Z]{0,7}",
    ) {
        let authorization: Vec<&[u8]> = authorization.iter().map(Vec::as_slice).collect();
        let dpop: Vec<&[u8]> = dpop.iter().map(Vec::as_slice).collect();
        let request = EdgeRequest { method: &method, authorization: &authorization, dpop: &dpop };
        let refusal = shared_gate().admit(&open_route(), &request, now());
        prop_assert!(refusal.is_err());
        let status = refusal.err().map(|refusal| refusal.status());
        prop_assert!(matches!(status, Some(400 | 401)));
    }

    /// The time checks agree with a model of the rules: refused once
    /// `now >= exp` (no expiry leeway by default), when `iat` or `nbf` is
    /// more than the leeway ahead, when `exp <= iat`, and when the lifetime
    /// exceeds the issuer's maximum (an hour for issuer A, which sets
    /// nothing). Admitted otherwise.
    #[test]
    fn time_checks_follow_the_model(
        iat in -200_000_i64..200_000,
        lifetime in -10_i64..100_000,
        nbf in prop::option::of(-200_000_i64..200_000),
        at in -200_000_i64..200_000,
    ) {
        let exp = iat + lifetime;
        let mut claims = claims(OKTA);
        claims["iat"] = json!(NOW_SECS + iat);
        claims["exp"] = json!(NOW_SECS + exp);
        if let Some(nbf) = nbf {
            claims["nbf"] = json!(NOW_SECS + nbf);
        }
        let token = okta_token(&claims);
        let config = config();
        let verdict = verify_access_token(&token, &config, secs(at)).map(|_| ()).err();

        let expected = if exp <= iat {
            Some(TokenRefusal::MalformedClaims)
        } else if at >= exp {
            Some(TokenRefusal::Expired)
        } else if iat > at + 60 {
            Some(TokenRefusal::IssuedInFuture)
        } else if nbf.is_some_and(|nbf| nbf > at + 60) {
            Some(TokenRefusal::NotYetValid)
        } else if exp - iat > 3_600 {
            Some(TokenRefusal::LifetimeTooLong)
        } else {
            None
        };
        prop_assert_eq!(verdict, expected);
    }

    /// A proof is admitted once and refused every other time, whatever the
    /// order of the requests within its window.
    #[test]
    fn a_proof_is_admitted_exactly_once(offsets in prop::collection::vec(0_i64..=60, 1..6)) {
        let gate = tatarus_edge_auth::Gate::new(
            config(),
            MemoryProofReplay::new(100, secs(-60)),
            lapsed_sessions(100),
        );
        let client = Client::es256();
        let token = okta_token(&bound(claims(OKTA), &client));
        let proof = client.proof("POST", RESOURCE, &token);
        let request = Req::dpop(&token, &proof);
        let admitted = offsets
            .iter()
            .filter(|offset| request.admit(&gate, &open_route(), secs(**offset)).is_ok())
            .count();
        prop_assert_eq!(admitted, 1);
    }
}

#[test]
fn the_shared_token_is_admitted_unaltered() {
    // The property above is only meaningful if the original passes.
    let header = format!("Bearer {}", token());
    let authorization = [header.as_bytes()];
    let request = EdgeRequest {
        method: "POST",
        authorization: &authorization,
        dpop: &[],
    };
    assert!(shared_gate().admit(&open_route(), &request, now()).is_ok());
    assert_eq!(UnixMillis::from_secs(NOW_SECS), now());
}
