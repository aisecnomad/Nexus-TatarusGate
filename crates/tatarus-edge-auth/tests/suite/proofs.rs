//! A DPoP proof's own checks (RFC 9449 section 4.3), short of the replay
//! check, which the gate's tests cover.

use serde_json::{Value, json};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64url_encode};
use tatarus_edge_auth::{
    HttpsUri, MAX_PROOF_JTI_LEN, MAX_PROOF_LEN, ProofRefusal, ProofRequest, token_hash,
    verify_proof,
};

use crate::common::*;

const TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1In0.c2ln";

fn endpoint() -> HttpsUri {
    HttpsUri::parse(RESOURCE).unwrap()
}

fn check(proof: &str) -> Result<(), ProofRefusal> {
    check_for("POST", proof)
}

fn check_for(method: &str, proof: &str) -> Result<(), ProofRefusal> {
    let endpoint = endpoint();
    let request = ProofRequest {
        method,
        endpoint: &endpoint,
        access_token: TOKEN,
    };
    verify_proof(proof, &request, now()).map(|_| ())
}

fn with_claims(client: &Client, edit: impl FnOnce(&mut Value)) -> String {
    let mut claims = client.proof_claims("POST", RESOURCE, TOKEN);
    edit(&mut claims);
    client.sign(&client.proof_header(), &claims)
}

fn with_header(client: &Client, edit: impl FnOnce(&mut Value)) -> String {
    let mut header = client.proof_header();
    edit(&mut header);
    client.sign(&header, &client.proof_claims("POST", RESOURCE, TOKEN))
}

#[test]
fn a_proof_with_an_es256_or_ed25519_key_passes_and_names_its_key() {
    for client in [Client::es256(), Client::ed25519()] {
        let proof = client.proof("POST", RESOURCE, TOKEN);
        let endpoint = endpoint();
        let request = ProofRequest {
            method: "POST",
            endpoint: &endpoint,
            access_token: TOKEN,
        };
        let verified = verify_proof(&proof, &request, now()).unwrap();
        assert_eq!(verified.thumbprint().as_str(), client.jkt());
        assert_eq!(verified.issued_at(), now());
        assert!(verified.jti().starts_with("proof-"));
        assert!(!format!("{verified:?}").contains(verified.jti()));
        let debug = format!("{verified:?}");
        assert!(debug.starts_with("VerifiedProof"));
        assert!(debug.contains(&client.jkt()));
    }
}

#[test]
fn the_header_carries_a_public_key_and_the_type() {
    let client = Client::es256();
    let untyped = with_header(&client, |header| {
        header.as_object_mut().unwrap().remove("typ");
    });
    assert_eq!(check(&untyped), Err(ProofRefusal::NotTyped));
    let jwt = with_header(&client, |header| header["typ"] = json!("JWT"));
    assert_eq!(check(&jwt), Err(ProofRefusal::NotTyped));
    let typed = with_header(&client, |header| {
        header["typ"] = json!("application/dpop+jwt")
    });
    assert_eq!(check(&typed), Ok(()));

    let keyless = with_header(&client, |header| {
        header.as_object_mut().unwrap().remove("jwk");
    });
    assert_eq!(check(&keyless), Err(ProofRefusal::MalformedHeader));
    // A private key in the header is refused, not used.
    let private = with_header(&client, |header| {
        header["jwk"]["d"] = json!("jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI");
    });
    assert_eq!(check(&private), Err(ProofRefusal::MalformedHeader));
    let rsa = with_header(&client, |header| {
        header["jwk"] = json!({"kty": "RSA", "n": "AQAB", "e": "AQAB"});
    });
    assert_eq!(check(&rsa), Err(ProofRefusal::MalformedHeader));
    let symmetric = with_header(&client, |header| {
        header["jwk"] = json!({"kty": "oct", "k": "c2VjcmV0"});
    });
    assert_eq!(check(&symmetric), Err(ProofRefusal::MalformedHeader));
}

#[test]
fn the_signature_is_under_the_proofs_own_key_and_its_algorithm() {
    let client = Client::es256();
    let other = Client::es256();
    // The header names one key, another key signs.
    let mut header = client.proof_header();
    header["jwk"] = serde_json::to_value(other.key.public_key()).unwrap();
    let swapped = client.sign(&header, &client.proof_claims("POST", RESOURCE, TOKEN));
    assert_eq!(check(&swapped), Err(ProofRefusal::BadSignature));
    // The header names another algorithm than the key's.
    let renamed = with_header(&client, |header| header["alg"] = json!("EdDSA"));
    assert_eq!(check(&renamed), Err(ProofRefusal::BadSignature));
    let none = with_header(&client, |header| header["alg"] = json!("none"));
    assert_eq!(check(&none), Err(ProofRefusal::BadSignature));
    let critical = with_header(&client, |header| header["crit"] = json!(["htm"]));
    assert_eq!(check(&critical), Err(ProofRefusal::BadSignature));
}

#[test]
fn the_proof_is_for_this_method_and_this_endpoint() {
    let client = Client::es256();
    assert_eq!(
        check_for("GET", &client.proof("POST", RESOURCE, TOKEN)),
        Err(ProofRefusal::WrongMethod)
    );
    assert_eq!(
        check(&client.proof("post", RESOURCE, TOKEN)),
        Err(ProofRefusal::WrongMethod)
    );
    for htu in [
        "https://gate.example/mcp/tools",
        "https://gate.example/",
        "https://other.example/mcp",
        "http://gate.example/mcp",
        "https://gate.example:8443/mcp",
        "https://gate.example/mcp/",
        "https://user@gate.example/mcp",
        "gate.example/mcp",
    ] {
        assert_eq!(
            check(&client.proof("POST", htu, TOKEN)),
            Err(ProofRefusal::WrongUri),
            "{htu}"
        );
    }
    // The same endpoint in another spelling, or with a query or fragment,
    // which RFC 9449 says to ignore.
    for htu in [
        "https://GATE.example/mcp",
        "HTTPS://gate.example/mcp",
        "https://gate.example:443/mcp",
        "https://gate.example/./mcp",
        "https://gate.example/x/../mcp",
        "https://gate.example/%6Dcp",
        "https://gate.example/mcp?a=1",
        "https://gate.example/mcp#f",
    ] {
        assert_eq!(check(&client.proof("POST", htu, TOKEN)), Ok(()), "{htu}");
    }
}

#[test]
fn the_proof_is_recent_and_bound_to_the_token_presented() {
    let client = Client::es256();
    let at = |offset: i64| with_claims(&client, |claims| claims["iat"] = json!(NOW_SECS + offset));
    assert_eq!(check(&at(-60)), Ok(()));
    assert_eq!(check(&at(10)), Ok(()));
    assert_eq!(check(&at(-61)), Err(ProofRefusal::OutOfWindow));
    // At most 10 s ahead (MAX_PROOF_AHEAD), though up to 60 s old.
    assert_eq!(check(&at(11)), Err(ProofRefusal::OutOfWindow));
    assert_eq!(check(&at(60)), Err(ProofRefusal::OutOfWindow));
    let fractional = with_claims(&client, |claims| {
        claims["iat"] = json!(f64::from(1_800_000_000_u32) + 0.5)
    });
    assert_eq!(check(&fractional), Ok(()));

    let unbound = with_claims(&client, |claims| {
        claims.as_object_mut().unwrap().remove("ath");
    });
    assert_eq!(check(&unbound), Err(ProofRefusal::WrongTokenHash));
    let other = with_claims(&client, |claims| claims["ath"] = json!(token_hash("other")));
    assert_eq!(check(&other), Err(ProofRefusal::WrongTokenHash));
    let padded = with_claims(&client, |claims| {
        claims["ath"] = json!(format!("{}=", token_hash(TOKEN)));
    });
    assert_eq!(check(&padded), Err(ProofRefusal::WrongTokenHash));
    // RFC 9449 section 4.2: ath is the base64url SHA-256 of the token text.
    assert_eq!(
        token_hash(TOKEN),
        b64url_encode(tatarus_crypto::sha256(TOKEN.as_bytes()).as_bytes())
    );
}

#[test]
fn the_claims_are_present_once_with_their_types() {
    let client = Client::es256();
    for name in ["jti", "htm", "htu", "iat"] {
        let missing = with_claims(&client, |claims| {
            claims.as_object_mut().unwrap().remove(name);
        });
        assert_eq!(
            check(&missing),
            Err(ProofRefusal::MalformedClaims),
            "{name}"
        );
        let null = with_claims(&client, |claims| claims[name] = json!(null));
        assert_eq!(check(&null), Err(ProofRefusal::MalformedClaims), "{name}");
    }
    for jti in [
        json!(""),
        json!("a\tb"),
        json!("x".repeat(MAX_PROOF_JTI_LEN + 1)),
    ] {
        let bad = with_claims(&client, |claims| claims["jti"] = jti.clone());
        assert_eq!(check(&bad), Err(ProofRefusal::MalformedClaims), "{jti}");
    }
    let longest = with_claims(&client, |claims| {
        claims["jti"] = json!("x".repeat(MAX_PROOF_JTI_LEN));
    });
    assert_eq!(check(&longest), Ok(()));
    let ath_not_text = with_claims(&client, |claims| claims["ath"] = json!(1));
    assert_eq!(check(&ath_not_text), Err(ProofRefusal::MalformedClaims));
}

#[test]
fn malformed_and_oversized_proofs_are_not_compact() {
    let client = Client::es256();
    let proof = client.proof("POST", RESOURCE, TOKEN);
    assert_eq!(check(""), Err(ProofRefusal::NotCompact));
    assert_eq!(check(&format!("{proof}.x")), Err(ProofRefusal::NotCompact));
    assert_eq!(check(&format!("{proof}=")), Err(ProofRefusal::NotCompact));
    let long = with_claims(&client, |claims| {
        claims["pad"] = json!("x".repeat(MAX_PROOF_LEN))
    });
    assert_eq!(check(&long), Err(ProofRefusal::NotCompact));
    // A proof signed by a key the header does not carry is not a proof of
    // anything, even with an identity provider's key.
    let idp = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let signing_input = format!(
        "{}.{}",
        b64url_encode(client.proof_header().to_string().as_bytes()),
        b64url_encode(
            client
                .proof_claims("POST", RESOURCE, TOKEN)
                .to_string()
                .as_bytes()
        )
    );
    let signature = idp.sign(signing_input.as_bytes()).unwrap();
    let forged = format!("{signing_input}.{}", b64url_encode(&signature));
    assert_eq!(check(&forged), Err(ProofRefusal::BadSignature));
}
