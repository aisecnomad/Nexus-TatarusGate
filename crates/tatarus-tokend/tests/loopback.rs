//! The Token Service endpoints over real mutual TLS on a loopback socket.
//!
//! Each test starts the endpoint on `127.0.0.1`, connects as one of several workloads issued by a
//! development authority, and speaks the JSON of [`tatarus_tokend::wire`]. What is under test is
//! what the process adds to the library: who may call which endpoint, what is refused before a
//! body is read, that a token is never returned before its record is durable, and that a stale
//! revocation list stops every mint.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use http::{Method, StatusCode};
use serde_json::Value;
use tatarus_core::{Clock, Namespace, Reason, Stage, Subject, UnixMillis, UserHandle};
use tatarus_crypto::{b64_encode, sha256};
use tatarus_token_service::{ADVISORY_LABEL_MAX, RevocationSelector, valid_advisory_label};
use tatarus_tokend::REFUSAL_LINES_PER_WINDOW;
use tatarus_tokend::wire::{
    ConfirmationBody, EXCHANGE_PATH, FEDERATED_ROOT_PATH, FederatedRootBody, FlowBody, HEALTH_PATH,
    HealthBody, ProviderBody, ROOT_PATH, SessionBody, TOKEN_EXCHANGE_GRANT, TokenResponse,
};

use common::*;

// ---- Tests ------------------------------------------------------------------------------------

#[tokio::test]
async fn a_root_and_an_exchange_are_minted_and_each_is_recorded_before_it_is_returned() {
    let world = World::start().await;

    let root = world.root().await;
    assert_eq!(root.token_type, "Bearer");
    assert_eq!(root.scope, "a2a:invoke");
    // The answer says whom the token is for and which key it is bound to, so that a caller can
    // check them against what it asked for without opening the token.
    assert_eq!(root.audience.as_str(), "https://specialist.internal/a2a");
    assert_eq!(root.cnf, ConfirmationBody::X5tS256(sha256(b"planner")));
    assert_eq!(
        world.harness.records().len(),
        1,
        "the root's record came first"
    );

    let (status, body) = world
        .harness
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(root.access_token.clone(), None),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let child: TokenResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(child.scope, "payments:refund");
    assert_eq!(child.audience.as_str(), "https://payments.internal/mcp");
    assert_eq!(
        child.cnf,
        ConfirmationBody::X5tS256(world.specialist.thumbprint),
        "a token minted for a direct caller is bound to that caller's certificate"
    );
    assert_eq!(child.txn, root.txn, "the exchange stays in the root's tree");
    assert_ne!(child.jti, root.jti);

    let records = world.harness.records();
    assert_eq!(records.len(), 2);
    let recorded: BTreeSet<String> = records
        .iter()
        .map(|record| record.jti.as_str().to_owned())
        .collect();
    assert!(recorded.contains(root.jti.as_str()));
    assert!(recorded.contains(child.jti.as_str()));
}

#[tokio::test]
async fn the_allowlist_is_the_signed_catalog_and_a_refusal_is_a_fixed_reason() {
    let world = World::start().await;
    let root = world.root().await;
    let token = root.access_token;
    let h = &world.harness;
    let root_request = root_body(sha256(b"planner"), 1);
    let exchange = exchange_body(token, None);

    // A workload the catalog does not know gets nothing, from any endpoint.
    for path in [ROOT_PATH, EXCHANGE_PATH] {
        let (status, body) = h.post(&world.stranger, path, &root_request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(refusal(&body).reason, Reason::RouteForbidden, "{path}");
        assert_fixed_refusal(&body);
    }
    let (status, body) = h
        .send(&world.stranger, Method::GET, HEALTH_PATH, Vec::new())
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refusal(&body).reason, Reason::RouteForbidden);
    // An edge initiator starts trees and exchanges nothing; an agent exchanges and starts nothing.
    let (status, body) = h.post(&world.edge, EXCHANGE_PATH, &exchange).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refusal(&body).reason, Reason::RouteForbidden);
    let (status, body) = h.post(&world.specialist, ROOT_PATH, &root_request).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refusal(&body).reason, Reason::RouteForbidden);
    // Neither refusal cost a record: nothing was minted.
    assert_eq!(h.records().len(), 1);
}

#[tokio::test]
async fn a_caller_off_the_allowlist_is_refused_before_its_body_is_read() {
    let world = World::start().await;
    // A body that is not JSON and one that is far over the limit: the refusal is the same, and it
    // is the allowlist's, not the parser's.
    for body in [b"\x00\x01 not json".to_vec(), vec![b'{'; 3 * 1024 * 1024]] {
        let (status, answer) = world
            .harness
            .send(&world.stranger, Method::POST, EXCHANGE_PATH, body)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(refusal(&answer).reason, Reason::RouteForbidden);
    }
}

#[tokio::test]
async fn a_body_that_is_not_exactly_the_wire_message_is_refused() {
    let world = World::start().await;
    let root = world.root().await;
    let h = &world.harness;
    let valid = serde_json::to_value(exchange_body(root.access_token.clone(), None)).unwrap();

    // A member the message does not have.
    let mut extra = valid.clone();
    extra["audience_override"] = Value::from("payments-mcp");
    let (status, body) = h
        .send(
            &world.specialist,
            Method::POST,
            EXCHANGE_PATH,
            serde_json::to_vec(&extra).unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body).reason, Reason::MalformedRequest);

    // A grant this endpoint does not serve.
    let mut grant = valid.clone();
    grant["grant_type"] = Value::from("client_credentials");
    let (status, body) = h
        .send(
            &world.specialist,
            Method::POST,
            EXCHANGE_PATH,
            serde_json::to_vec(&grant).unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body).reason, Reason::MalformedRequest);

    // A duplicate member, which a lenient parser would resolve by taking the last.
    let duplicate = format!(
        r#"{{"grant_type":"{TOKEN_EXCHANGE_GRANT}","grant_type":"{TOKEN_EXCHANGE_GRANT}"}}"#
    );
    let (status, _) = h
        .send(
            &world.specialist,
            Method::POST,
            EXCHANGE_PATH,
            duplicate.into_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A body over the limit is refused as too large, not read to the end.
    let (status, body) = h
        .send(
            &world.specialist,
            Method::POST,
            EXCHANGE_PATH,
            vec![b' '; 3 * 1024 * 1024],
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(refusal(&body).reason, Reason::TooLarge);

    // The method is part of the route.
    let (status, _) = h
        .send(&world.specialist, Method::GET, EXCHANGE_PATH, Vec::new())
        .await;
    assert!(status.is_client_error(), "{status}");

    // None of it minted anything.
    assert_eq!(h.records().len(), 1);
}

#[tokio::test]
async fn a_stale_revocation_list_stops_every_mint_and_health_says_so() {
    let world = World::start().await;
    let root = world.root().await;
    let h = &world.harness;

    let (status, body) = h
        .send(&world.edge, Method::GET, HEALTH_PATH, Vec::new())
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let health: HealthBody = serde_json::from_slice(&body).unwrap();
    assert!(health.revocation_current);
    assert_eq!(health.catalog_version, 1);

    h.set_fresh(false);
    let (status, body) = h
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), 1))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&body).reason, Reason::StaleFreshness);
    let (status, body) = h
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(root.access_token, None),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&body).reason, Reason::StaleFreshness);
    let (status, body) = h
        .send(&world.edge, Method::GET, HEALTH_PATH, Vec::new())
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&body).reason, Reason::StaleFreshness);
    assert_eq!(h.records().len(), 1, "nothing was minted while stale");

    // The same request mints again once the list is current.
    h.set_fresh(true);
    world.root_on(4).await;
    assert_eq!(h.records().len(), 2);
}

/// `REV-017` for the edge initiator: a kill of one edge replica stops the tree that replica
/// asks for, and a sibling replica of the same workload still opens one. The pod is the one
/// the caller's certificate names, not one the request body claims.
#[tokio::test]
async fn a_revoked_edge_instance_opens_no_tree_and_its_sibling_still_does() {
    let world = World::start().await;
    world
        .harness
        .revoke(RevocationSelector::PodInstance(world.edge.pod.clone()));
    let (status, body) = world
        .harness
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), 1))
        .await;
    assert!(status.is_client_error(), "{status}");
    assert_fixed_refusal(&body);
    assert!(world.harness.records().is_empty());

    let sibling = world
        .harness
        .workload(&spiffe("tatarus-system", "gateway-edge"), pod(92));
    let (status, body) = world
        .harness
        .post(&sibling, ROOT_PATH, &root_body(sha256(b"planner"), 1))
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

#[tokio::test]
async fn a_revoked_subject_gets_no_token() {
    let world = World::start().await;
    world
        .harness
        .revoke(RevocationSelector::Subject(Subject::Service(spiffe(
            "finance",
            "scheduler",
        ))));
    let (status, body) = world
        .harness
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), 1))
        .await;
    assert!(status.is_client_error(), "{status}");
    assert_fixed_refusal(&body);
    assert!(world.harness.records().is_empty());
}

#[tokio::test]
async fn a_token_is_withheld_when_its_record_cannot_be_made_durable() {
    let world = World::start().await;
    world.harness.log.refuse.store(true, Ordering::SeqCst);
    let (status, body) = world
        .harness
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), 1))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&body).reason, Reason::RecordUnavailable);
    // The answer holds no token, and no member that could carry one.
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(!text.contains("access_token"), "{text}");
    assert!(!text.contains("eyJ"), "{text}");
    assert_fixed_refusal(&body);
    assert!(world.harness.records().is_empty());
}

#[tokio::test]
async fn a_refusal_is_logged_under_the_trace_the_caller_was_given_and_without_what_it_sent() {
    let world = World::start().await;
    let stranger = &world.stranger;
    // The body says something that must not reach the log, whoever it is addressed to.
    let body = br#"{"client_id":"marker-client-4f9d2c","note":"marker-body-7a1e"}"#.to_vec();
    let (status, answer) = world
        .harness
        .send(stranger, Method::POST, ROOT_PATH, body)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let line = line_for(&trace_of(&answer));
    assert!(line.contains("level=INFO"), "{line}");
    assert!(line.contains("reason=\"route_forbidden\""), "{line}");
    assert!(line.contains("stage=\"gate3\""), "{line}");
    assert!(line.contains("route=\"root\""), "{line}");
    assert!(
        line.contains(&format!("peer=\"{}\"", stranger.id)),
        "{line}"
    );
    assert!(!line.contains("marker-"), "{line}");
}

#[tokio::test]
async fn a_refused_mint_is_logged_with_the_check_that_failed_and_not_the_token() {
    let world = World::start().await;
    let root = world.root().await;
    world
        .harness
        .revoke(RevocationSelector::Subject(Subject::Service(spiffe(
            "finance",
            "scheduler",
        ))));
    let (status, answer) = world
        .harness
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(root.access_token.clone(), None),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "{}",
        String::from_utf8_lossy(&answer)
    );
    assert_eq!(refusal(&answer).reason, Reason::Revoked);

    let line = line_for(&trace_of(&answer));
    assert!(line.contains("reason=\"revoked\""), "{line}");
    assert!(line.contains("route=\"exchange\""), "{line}");
    assert!(
        line.contains(&format!("peer=\"{}\"", world.specialist.id)),
        "{line}"
    );
    // The operator is told which check failed. The caller was told only the reason.
    assert!(line.contains(" detail=\""), "{line}");
    // The token it was sent is a credential, and the line is not a place for one.
    assert!(!line.contains(&root.access_token), "{line}");
    assert!(!line.contains("eyJ"), "{line}");
}

#[tokio::test]
async fn a_request_for_a_route_that_does_not_exist_is_logged_without_the_path() {
    let world = World::start().await;
    let (status, answer) = world
        .harness
        .send(
            &world.edge,
            Method::GET,
            "/v1/token/marker-path-5c1b",
            Vec::new(),
        )
        .await;
    assert!(status.is_client_error(), "{status}");
    let line = line_for(&trace_of(&answer));
    assert!(line.contains("route=\"unknown\""), "{line}");
    assert!(line.contains("reason=\"unsupported_operation\""), "{line}");
    assert!(!line.contains("marker-"), "{line}");
}

#[tokio::test]
async fn a_refusal_that_a_dependency_caused_is_logged_as_a_warning() {
    let world = World::start().await;
    world.harness.set_fresh(false);
    let (status, answer) = world
        .harness
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), 1))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&answer).reason, Reason::StaleFreshness);
    let line = line_for(&trace_of(&answer));
    assert!(line.contains("level=WARN"), "{line}");
    assert!(line.contains("reason=\"stale_freshness\""), "{line}");
}

#[tokio::test]
async fn a_flood_of_refusals_from_one_peer_writes_a_bounded_number_of_lines() {
    let world = World::start().await;
    let limit = usize::try_from(REFUSAL_LINES_PER_WINDOW).unwrap();
    let requests = limit * 4;
    let mut traces = Vec::new();
    for _ in 0..requests {
        let (status, answer) = world
            .harness
            .send(&world.stranger, Method::POST, ROOT_PATH, b"{}".to_vec())
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        traces.push(trace_of(&answer));
    }
    // Every caller was told, and refused; the log is what is limited.
    let lines = logged();
    let written: Vec<&String> = lines
        .iter()
        .filter(|line| traces.iter().any(|trace| line.contains(trace.as_str())))
        .collect();
    // The loop can straddle the end of a window, so two windows' worth is the most.
    assert!(!written.is_empty(), "no refusal was logged");
    assert!(
        written.len() <= 2 * limit,
        "{} lines for {requests} refusals",
        written.len()
    );
    assert!(
        written.len() < requests,
        "every refusal of a flood was written"
    );
    // The last line of a window that hit the limit says so.
    assert!(
        written.iter().any(|line| line.contains(" limited=true")),
        "{written:#?}"
    );
}

#[tokio::test]
async fn an_advisory_label_is_bounded_to_what_a_kill_can_name() {
    let world = World::start().await;
    let h = &world.harness;
    let with_label = |label: &str, pod: u32| {
        let mut body = root_body(sha256(b"planner"), pod);
        body.advisory_label = Some(label.to_owned());
        body
    };

    // Strings a caller chose that the service would otherwise keep for the life of the tree.
    let refused_labels = [
        String::new(),
        "x".repeat(ADVISORY_LABEL_MAX + 1),
        "x".repeat(1_500_000),
        "line one\nline two".to_owned(),
        "has space".to_owned(),
        "caf\u{e9}".to_owned(),
        "quote\"".to_owned(),
    ];
    for (pod, label) in (10_u32..).zip(&refused_labels) {
        let (status, body) = h
            .post(&world.edge, ROOT_PATH, &with_label(label, pod))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{} bytes", label.len());
        assert_eq!(refusal(&body).reason, Reason::MalformedRequest);
    }
    assert!(h.records().is_empty(), "a refused label minted");

    // The longest label, in every character a label may use, is the same label a kill names.
    let longest = format!("{}{}", "a._:/-Z9", "x".repeat(ADVISORY_LABEL_MAX - 8));
    assert_eq!(longest.len(), ADVISORY_LABEL_MAX);
    assert!(valid_advisory_label(&longest));
    let (status, body) = h
        .post(&world.edge, ROOT_PATH, &with_label(&longest, 30))
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

#[tokio::test]
async fn a_forwarded_actor_is_the_one_its_own_certificate_chain_proves() {
    let world = World::start().await;
    let root = world.self_root().await;
    let h = &world.harness;
    let token = root.access_token;

    // The gateway exchanges for the specialist and shows the specialist's chain.
    let (status, body) = h
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(token.clone(), Some(world.actor_for(&world.specialist))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let child: TokenResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(child.scope, "payments:refund");
    assert_eq!(child.audience.as_str(), "https://payments.internal/mcp");
    assert_eq!(
        child.cnf,
        ConfirmationBody::X5tS256(world.egress.thumbprint),
        "a token minted through a gateway is bound to the gateway's certificate, which is the \
         key that will present it, and not to the agent's"
    );

    // It cannot name the specialist and show the stranger's chain.
    let mut forged = world.actor_for(&world.specialist);
    forged.certificate_chain = vec![b64_encode(&world.stranger.leaf_der)];
    let (status, body) = h
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(token.clone(), Some(forged)),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(refusal(&body).reason, Reason::Unauthenticated);

    // It cannot name the specialist on another pod than its certificate names.
    let mut other_pod = world.actor_for(&world.specialist);
    other_pod.pod_uid = pod(77);
    let (status, body) = h
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(token.clone(), Some(other_pod)),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(refusal(&body).reason, Reason::Unauthenticated);

    // It cannot name an actor that holds a valid certificate but is not the holder of the
    // token: the token is bound to the specialist's certificate.
    let planner = h.workload(&spiffe("finance", "planner-agent"), pod(5));
    let (status, body) = h
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(token.clone(), Some(world.actor_for(&planner))),
        )
        .await;
    assert!(status.is_client_error(), "{status}");
    assert_fixed_refusal(&body);

    // A chain that is not a chain is a malformed request.
    let mut garbage = world.actor_for(&world.specialist);
    garbage.certificate_chain = vec!["!!not base64!!".to_owned()];
    let (status, body) = h
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(token.clone(), Some(garbage)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body).reason, Reason::MalformedRequest);

    // A registered agent may not speak for another: only a forwarding gateway forwards.
    let (status, body) = h
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(token, Some(world.actor_for(&world.specialist))),
        )
        .await;
    assert!(status.is_client_error(), "{status}");
    assert_fixed_refusal(&body);

    // Only the root and the first exchange minted.
    assert_eq!(h.records().len(), 2);
}

/// A call has one caller. With no actor in the body, the caller is the peer of the connection.
/// With one, it is the actor a forwarding gateway shows a chain for, and only a gateway may say
/// so. A body that names an actor does not fall back to serving its sender as itself: the
/// forwarded actor is a different type from the connection's peer (`tatarus_net::ForwardedActor`),
/// so `ExchangeCaller::Direct` cannot be built from it, and the endpoint refuses the sender.
#[tokio::test]
async fn a_body_that_names_an_actor_is_never_served_as_a_direct_call() {
    let world = World::start().await;
    let root = world.root().await;
    let h = &world.harness;
    assert_eq!(h.records().len(), 1);

    // The control: the same agent with the same token and target, naming nobody, is served as
    // itself.
    let (status, body) = h
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(root.access_token.clone(), None),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let served: TokenResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        served.cnf,
        ConfirmationBody::X5tS256(world.specialist.thumbprint)
    );
    assert_eq!(h.records().len(), 2);

    // Naming itself, naming another registered agent and naming a workload the catalog does not
    // know are all refused. Each chain is a good one: the refusal is that the sender is no
    // gateway, not that the chain failed.
    let planner = h.workload(&spiffe("finance", "planner-agent"), pod(5));
    for (who, named) in [
        ("itself", &world.specialist),
        ("another agent", &planner),
        ("a stranger", &world.stranger),
    ] {
        let (status, body) = h
            .post(
                &world.specialist,
                EXCHANGE_PATH,
                &exchange_body(root.access_token.clone(), Some(world.actor_for(named))),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "naming {who}");
        let refused = refusal(&body);
        assert_eq!(refused.reason, Reason::RouteForbidden, "naming {who}");
        assert_eq!(refused.stage, Stage::Admit, "naming {who}");
        assert_fixed_refusal(&body);
    }
    assert_eq!(h.records().len(), 2, "a refused call minted a token");
}

#[tokio::test]
async fn a_gateway_vouches_for_the_first_hop_only() {
    // A token that already carries an actor chain is past the first hop. The gateway's word is
    // not enough there (`ADR 0006`): the agent must show its own proof, which this endpoint can
    // check only with a nonce store.
    let world = World::start().await;
    let root = world.root().await;
    let (status, body) = world
        .harness
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(root.access_token, Some(world.actor_for(&world.specialist))),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(refusal(&body).reason, Reason::ProofRequired);
    assert_eq!(world.harness.records().len(), 1);
}

#[tokio::test]
async fn a_proof_with_no_nonce_store_is_refused_and_not_ignored() {
    // A gateway that carries the agent's proof is asking for high-assurance mode. With no store
    // to make the nonce single-use, the endpoint must refuse and not fall back to the weaker
    // mode on the strength of the chain alone.
    let world = World::start().await;
    let root = world.self_root().await;
    let mut actor = world.actor_for(&world.specialist);
    actor.proof = Some(tatarus_tokend::wire::ProofBody {
        compact_proof: "eyJhbGciOiJFUzI1NiJ9.e30.AAAA".to_owned(),
        method: "POST".to_owned(),
        body: String::new(),
    });
    let (status, body) = world
        .harness
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(root.access_token, Some(actor)),
        )
        .await;
    assert!(
        status.is_client_error() || status.is_server_error(),
        "{status}"
    );
    assert_fixed_refusal(&body);
    assert_eq!(world.harness.records().len(), 1);
    // The clock was not moved by any of this.
    assert_eq!(world.harness.clock.now(), T0);
}

#[tokio::test]
async fn a_federated_root_is_refused_until_a_provider_is_configured_and_only_the_edge_may_ask() {
    let world = World::start().await;
    let h = &world.harness;
    let body = FederatedRootBody {
        client_id: "edge-web".to_owned(),
        provider: ProviderBody::Keycloak,
        flow: FlowBody::ThreeLegged,
        tenant: Namespace::parse("finance").unwrap(),
        credential: "eyJhbGciOiJFUzI1NiJ9.e30.c2ln".to_owned(),
        session_started_at: None,
        session_issuer: None,
        entry_agent: name("planner-agent"),
        agent_pod_uid: pod(1),
        agent_cnf: ConfirmationBody::X5tS256(sha256(b"planner")),
        audience: name("specialist-agent"),
        tool: None,
        scope: scopes(&["a2a:invoke"]),
        requested_hops: Some(2),
        requested_tree_ttl_secs: None,
        high_assurance: false,
        advisory_label: None,
    };

    // The route exists and is the edge's. A process with no federation router configured says so
    // with a fixed refusal and mints nothing: it does not fall back to some other way of
    // opening a tree.
    let (status, answer) = h.post(&world.edge, FEDERATED_ROOT_PATH, &body).await;
    assert!(status.is_client_error(), "{status}");
    assert_eq!(refusal(&answer).reason, Reason::UnsupportedOperation);
    assert_fixed_refusal(&answer);
    assert!(!String::from_utf8_lossy(&answer).contains("eyJ"));

    // An agent, a stranger, and the gateway's own workload cannot ask for one at all.
    for who in [&world.specialist, &world.stranger] {
        let (status, answer) = h.post(who, FEDERATED_ROOT_PATH, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(refusal(&answer).reason, Reason::RouteForbidden);
    }
    assert!(h.records().is_empty());
}

#[tokio::test]
async fn a_root_that_names_an_identity_provider_session_is_refused_while_none_is_configured() {
    let world = World::start().await;
    let h = &world.harness;
    let mut body = root_body(sha256(b"planner"), 1);
    body.sub = Subject::User(UserHandle::parse("usr_0123456789abcdef").unwrap());
    body.session_started_at = Some(T0);
    body.session_ends_at = Some(UnixMillis(T0.0 + 3_600_000));
    body.session = Some(SessionBody {
        key: "session-1".to_owned(),
        issuer: "keycloak-prod".to_owned(),
        expect_issuer: "https://idp.example/realms/prod".to_owned(),
        expect_subject: "user-1".to_owned(),
        expect_client_id: "edge-web".to_owned(),
        expect_sid: None,
        expect_jti: None,
    });

    // This process holds no session policy, so it cannot poll the provider for the session and
    // does not pretend to: the tree is not opened on the strength of a session it cannot watch.
    let (status, answer) = h.post(&world.edge, ROOT_PATH, &body).await;
    assert!(status.is_client_error(), "{status}");
    assert_eq!(refusal(&answer).reason, Reason::Unauthenticated);
    assert_fixed_refusal(&answer);
    assert!(h.records().is_empty());
}

#[tokio::test]
async fn forwarding_gateway_requires_attested_intent_digest_when_intent_feed_enforced() {
    let world = World::with_required_gateway_intent().await;
    let root = world.self_root().await;
    let h = &world.harness;
    let token = root.access_token;

    // Without an operation binding, a forwarding gateway must be refused even when presenting a
    // valid forwarded actor certificate chain (Finding 4).
    let (status, body) = h
        .post(
            &world.egress,
            EXCHANGE_PATH,
            &exchange_body(token.clone(), Some(world.actor_for(&world.specialist))),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body).reason, Reason::MalformedRequest);
    assert_fixed_refusal(&body);

    // Naming an operation without `intent_digest` is equally refused.
    let mut missing_digest = exchange_body(token, Some(world.actor_for(&world.specialist)));
    missing_digest.operation = Some(tatarus_tokend::wire::OperationBody {
        operation_id: tatarus_core::OperationId::parse("op-00000000-0000-4000-8000-000000000042")
            .unwrap(),
        request_digest: sha256(b"body"),
        intent_digest: None,
    });
    let (status, body) = h.post(&world.egress, EXCHANGE_PATH, &missing_digest).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal(&body).reason, Reason::MalformedRequest);
    assert_fixed_refusal(&body);

    // Only the initial root was minted; neither unbound gateway attempt succeeded.
    assert_eq!(h.records().len(), 1);
}
