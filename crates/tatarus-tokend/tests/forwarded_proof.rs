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
        intent_digest: None,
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

/// Compare two first-hop exchanges for the same enrolled actor and target.
/// Each gets a new root. Time the client from request preparation through
/// reading the complete HTTP response. Keep setup and checks outside it.
async fn paired_exchanges(warmup: usize, pairs: usize) -> Vec<[u128; 2]> {
    use common::{name, root_body};
    use std::time::Instant;
    use tatarus_tokend::wire::{ConfirmationBody, ROOT_PATH, TokenResponse};

    let world = World::with_replay().await;
    let actor = &world.specialist;
    let issued = world
        .harness
        .ca
        .issue_workload(&actor.id, Some(&actor.pod), SVID_LIFETIME, T0)
        .unwrap();
    let key = PrivatePkcs8KeyDer::from_pem_slice(issued.private_key_pem().as_bytes()).unwrap();
    let signer = SigningKey::from_pkcs8(SignatureAlgorithm::Es256, key.secret_pkcs8_der()).unwrap();
    let leaf = CertificateDer::from(issued.certificate_der());
    let target = ResourceUri::parse("https://payments.internal/mcp").unwrap();
    let bytes = br#"{"id":1,"jsonrpc":"2.0","method":"tools/call"}"#;
    let mut forwarded = world.actor_for(actor);
    forwarded.certificate_chain = vec![b64_encode(issued.certificate_der())];
    let mut root = root_body(sha256(issued.certificate_der()), 1);
    root.entry_agent = name("specialist-agent");
    root.agent_pod_uid = actor.pod.clone();
    let mut results = Vec::with_capacity(pairs);
    let total = warmup.checked_add(pairs).unwrap();
    for pair in 0..total {
        let mut times = [0; 2];
        let first = pair % 2 == 1;
        for proof in [first, !first] {
            root.high_assurance = proof;
            let (status, response) = world.harness.post(&world.edge, ROOT_PATH, &root).await;
            assert_eq!(status, StatusCode::OK);
            let token: TokenResponse = serde_json::from_slice(&response).unwrap();
            // The proof-bearing tree must fail closed if the gateway omits
            // the proof. This request cannot use or create a child mint.
            if proof && pair == 0 {
                let missing = exchange_body(token.access_token.clone(), Some(forwarded.clone()));
                let before = world.harness.records().len();
                let (status, response) = send(&world, &missing).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(refusal(&response).reason, Reason::ProofRequired);
                assert_eq!(world.harness.records().len(), before);
            }
            let start = Instant::now();
            let mut caller = forwarded.clone();
            if proof {
                let binding =
                    ExchangeRequest::new(&target, &Method::POST, bytes, &token.access_token)
                        .unwrap();
                caller.proof = Some(ProofBody {
                    compact_proof: sign(&signer, &leaf, &binding, T0).unwrap(),
                    method: "POST".into(),
                    body: b64url_encode(bytes),
                });
            }
            let request = exchange_body(token.access_token, Some(caller));
            let (status, response) = send(&world, &request).await;
            let elapsed = start.elapsed().as_nanos();
            assert_eq!(status, StatusCode::OK);
            let child: TokenResponse = serde_json::from_slice(&response).unwrap();
            assert_eq!(child.txn, token.txn);
            assert_ne!(child.jti, token.jti);
            assert_eq!(
                child.cnf,
                ConfirmationBody::X5tS256(world.egress.thumbprint)
            );
            assert_eq!(child.audience, target);
            assert_eq!(child.scope, "payments:refund");
            assert_eq!(world.harness.records().last().unwrap().jti, child.jti);
            if proof {
                times[1] = elapsed;
            } else {
                times[0] = elapsed;
            }
        }
        if pair >= warmup {
            results.push(times);
        }
    }
    assert_eq!(world.harness.records().len(), total.checked_mul(4).unwrap());
    results
}

#[tokio::test]
async fn each_profile_mints_once_per_fresh_root_and_missing_proof_mints_nothing() {
    assert_eq!(paired_exchanges(0, 2).await.len(), 2);
}

/// Disposable endpoint timing only. Every block fits the default 100-root
/// burst allowance, including warmup. Use a fresh test PKI for each block.
#[tokio::test]
#[ignore = "paired local timing, run with --release --ignored --nocapture"]
async fn local_paired_exchange_cost() {
    let mut samples = Vec::new();
    for _ in 0..5 {
        samples.extend(paired_exchanges(4, 40).await);
    }
    assert_eq!(samples.len(), 200);
    // Preserve order so the reader can calculate paired differences.
    // Never include request, identity, proof, response or nonce material.
    let report = serde_json::json!({
        "schema": "tatarus.local-paired-exchange.v1",
        "release_qualified": false,
        "columns": ["default_ns", "proof_ns"],
        "blocks": 5,
        "warmup_pairs_per_block": 4,
        "pairs": samples,
    });
    #[allow(clippy::print_stderr)]
    {
        eprintln!("local_exchange {report}");
    }
}
