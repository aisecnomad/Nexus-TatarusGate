//! Exercise a request-bound SVID proof at the exchange endpoint.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use bytes::Bytes;
use common::{SVID_LIFETIME, T0, World, exchange_body, refusal};
use http::{Method, StatusCode};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject};
use tatarus_core::{OperationId, Reason, ResourceUri};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64_encode, b64url_encode, sha256};
use tatarus_exchange_proof::{ExchangeRequest, sign};
use tatarus_tokend::wire::{EXCHANGE_PATH, ExchangeBody, OperationBody, ProofBody};

async fn send(world: &World, request: &ExchangeBody) -> (StatusCode, Bytes) {
    world
        .harness
        .post(&world.egress, EXCHANGE_PATH, request)
        .await
}

#[tokio::test]
async fn one_signed_proof_commits_one_mint_even_when_raced() {
    let world = World::with_replay().await;
    let token = world.root().await.access_token;
    let actor = &world.specialist;
    let mut forwarded = world.actor_for(actor);
    let issued = world
        .harness
        .ca
        .issue_workload(&actor.id, Some(&actor.pod), SVID_LIFETIME, T0)
        .unwrap();
    forwarded.certificate_chain = vec![b64_encode(issued.certificate_der())];
    let key = PrivatePkcs8KeyDer::from_pem_slice(issued.private_key_pem().as_bytes()).unwrap();
    let signer = SigningKey::from_pkcs8(SignatureAlgorithm::Es256, key.secret_pkcs8_der()).unwrap();
    let target = ResourceUri::parse("https://payments.internal/mcp").unwrap();
    let bytes = br#"{"id":1,"jsonrpc":"2.0","method":"tools/call"}"#;
    let binding = ExchangeRequest::new(&target, &Method::POST, bytes, &token).unwrap();
    let compact_proof = sign(
        &signer,
        &CertificateDer::from(issued.certificate_der()),
        &binding,
        T0,
    )
    .unwrap();
    forwarded.proof = Some(ProofBody {
        compact_proof,
        method: "POST".into(),
        body: b64url_encode(bytes),
    });
    let request = exchange_body(token, Some(forwarded));

    // None of these requests can spend the original proof.
    let mut altered = request.clone();
    altered.actor.as_mut().unwrap().proof.as_mut().unwrap().body = b64url_encode(b"changed");
    assert_eq!(
        refusal(&send(&world, &altered).await.1).reason,
        Reason::ProofRequired
    );
    let mut other_operation = request.clone();
    other_operation.operation = Some(OperationBody {
        operation_id: OperationId::from_random([17; 16]),
        request_digest: sha256(b"changed"),
    });
    assert_eq!(
        refusal(&send(&world, &other_operation).await.1).reason,
        Reason::MalformedRequest
    );
    let (_, denied) = world
        .harness
        .post(&world.specialist, EXCHANGE_PATH, &request)
        .await;
    assert_eq!(refusal(&denied).reason, Reason::RouteForbidden);
    assert_eq!(world.harness.records().len(), 1);

    let (one, two) = tokio::join!(send(&world, &request), send(&world, &request));
    let (ok, duplicate) = if one.0 == StatusCode::OK {
        (one, two)
    } else {
        (two, one)
    };
    assert_eq!(ok.0, StatusCode::OK);
    assert_eq!(refusal(&duplicate.1).reason, Reason::ProofRequired);
    assert_eq!(world.harness.records().len(), 2);
}
