//! What the service's request and token types print under `{:?}`.
//!
//! Nothing in the process logs these today, and a `{:?}` in a log line, a panic message or an
//! `unwrap` on a result is how a credential gets into a log later. A token is a bearer
//! credential, and the body of a request may carry what its backend holds in confidence, so
//! neither is printed by any type that holds it, however deeply it is nested.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::collections::BTreeSet;

use http::Method;
use rustls_pki_types::CertificateDer;
use support::{Phase1World, T0, cnf_for, forwarded_actor, pod, service_root, spiffe, tls_peer};
use tatarus_core::{BackendName, ScopeName};
use tatarus_token_service::{
    ExchangeCaller, ExchangeRequest, ForwardedProof, RenewalRequest, RevocationSet,
};

const PROOF: &str = "eyJhbGciOiJFUzI1NiJ9.proof-payload-marker.proof-signature-marker";
const BODY: &[u8] = b"body-marker-5c1b";

/// How a `Vec<u8>` of `BODY` would be printed by a derived `Debug`.
const BODY_AS_NUMBERS: &str = "98, 111, 100, 121";

fn proof() -> ForwardedProof {
    ForwardedProof {
        chain: vec![CertificateDer::from(vec![1_u8, 2, 3])],
        compact_proof: PROOF.to_owned(),
        method: Method::POST,
        body: BODY.to_vec(),
    }
}

fn assert_hides_the_proof(shown: &str) {
    assert!(!shown.contains("proof-payload-marker"), "{shown}");
    assert!(!shown.contains("proof-signature-marker"), "{shown}");
    assert!(!shown.contains(BODY_AS_NUMBERS), "{shown}");
    assert!(!shown.contains("body-marker"), "{shown}");
}

#[test]
fn a_minted_token_does_not_print_itself_but_does_print_what_it_says() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let root = svc
        .mint_root(
            service_root(
                &world,
                "planner-agent",
                &pod(1),
                cnf_for(b"planner"),
                "specialist-agent",
                &["a2a:invoke"],
            ),
            &world.roots,
            &RevocationSet::new(),
            T0,
        )
        .unwrap();

    for shown in [format!("{root:?}"), format!("{root:#?}")] {
        assert!(!shown.contains(&root.compact_jws), "{shown}");
        assert!(!shown.contains("eyJ"), "{shown}");
        // A reader of the log still learns which tree it was.
        assert!(shown.contains(root.claims.txn.as_str()), "{shown}");
    }
}

#[test]
fn a_forwarded_proof_prints_neither_the_proof_nor_the_body_it_was_signed_over() {
    let shown = format!("{:?}", proof());
    assert_hides_the_proof(&shown);
    assert!(shown.contains("body_len"), "{shown}");
}

#[test]
fn what_nests_a_proof_hides_it_too() {
    let world = Phase1World::new();
    let gateway = tls_peer(
        &world.transport_ca,
        &spiffe("tatarus-system", "gateway-egress"),
        &pod(91),
    );
    let actor = forwarded_actor(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(2),
    );
    let caller = ExchangeCaller::GatewayWithProof {
        peer: gateway,
        actor,
        proof: proof(),
    };
    assert_hides_the_proof(&format!("{caller:?}"));

    let request = ExchangeRequest {
        approval: None,
        subject_token: "eyJ.subject-token-marker.sig".to_owned(),
        caller,
        target_backend: BackendName::parse("payments-mcp").unwrap(),
        target_tool: None,
        requested_scopes: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
        operation_binding: None,
        canonical_request: Some(BODY.to_vec()),
    };
    for shown in [format!("{request:?}"), format!("{request:#?}")] {
        assert_hides_the_proof(&shown);
        assert!(!shown.contains("subject-token-marker"), "{shown}");
    }

    let renewal = RenewalRequest {
        current_token: "eyJ.renewal-token-marker.sig".to_owned(),
        target_backend: BackendName::parse("payments-mcp").unwrap(),
        caller: tls_peer(
            &world.transport_ca,
            &spiffe("finance", "specialist-agent"),
            &pod(2),
        ),
    };
    assert!(!format!("{renewal:?}").contains("renewal-token-marker"));
}
