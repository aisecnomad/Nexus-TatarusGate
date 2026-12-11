//! The allowance each caller has for the mints it asks for, over real mutual TLS on loopback.
//!
//! The arithmetic of an allowance is tested where it is written, with the time passed in
//! (`tatarus_tokend::admission`). What is under test here is where the endpoint puts it: after the
//! allowlist and before the body, charged to the workload that connected and to nothing its body
//! says, on the routes that mint and on no other.
//!
//! The allowances here earn one request a minute, so that a test that has spent one does not see
//! it come back however slowly the machine runs. One test uses a faster one on purpose.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::{Duration, Instant};

use http::header::RETRY_AFTER;
use http::{Method, StatusCode};
use tatarus_core::{Reason, Stage};
use tatarus_crypto::sha256;
use tatarus_token_api::CallError;
use tatarus_tokend::wire::{EXCHANGE_PATH, HEALTH_PATH, KEYS_PATH, ROOT_PATH, TokenResponse};
use tatarus_tokend::{AdmissionLimits, Allowance};

use common::*;

/// An allowance of `burst` requests that earns one more a minute.
fn slow(burst: u32) -> Allowance {
    Allowance::new(burst, 1).unwrap()
}

/// Every kind of caller held to `burst` requests.
fn each(burst: u32) -> AdmissionLimits {
    AdmissionLimits {
        edge: slow(burst),
        agent: slow(burst),
        gateway: slow(burst),
    }
}

#[tokio::test]
async fn a_caller_over_its_allowance_is_told_how_long_to_wait_and_nothing_is_minted() {
    let world = World::start_with_admission(each(2)).await;
    let h = &world.harness;
    world.root_on(1).await;
    world.root_on(2).await;

    let body = serde_json::to_vec(&root_body(sha256(b"planner"), 3)).unwrap();
    let (status, headers, answer) = h
        .send_whole(&world.edge, Method::POST, ROOT_PATH, body)
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let refused = refusal(&answer);
    assert_eq!(refused.reason, Reason::RateLimited);
    assert_eq!(refused.stage, Stage::Admit);
    assert_fixed_refusal(&answer);
    // One request a minute, and the allowance was spent a moment ago: the wait is the minute,
    // or a second less if the machine was slow. The header says what the body says.
    let wait = refused.retry_after_secs.unwrap();
    assert!((58..=60).contains(&wait), "{wait}");
    assert_eq!(
        headers.get(RETRY_AFTER).unwrap().to_str().unwrap(),
        wait.to_string()
    );
    // Two trees were opened and recorded. The third request minted nothing.
    assert_eq!(h.records().len(), 2);

    // The operator's line says which allowance it was. The caller was not told.
    let line = line_for(&trace_of(&answer));
    assert!(line.contains("reason=\"rate_limited\""), "{line}");
    assert!(line.contains("stage=\"gate3\""), "{line}");
    assert!(line.contains("route=\"root\""), "{line}");
    assert!(
        line.contains("the caller has spent its allowance as an edge initiator"),
        "{line}"
    );
}

#[tokio::test]
async fn a_request_over_the_allowance_is_refused_before_its_body_is_read() {
    let world = World::start_with_admission(each(1)).await;
    world.root().await;
    // A body that is not JSON and one that is over the size limit would each be refused for
    // what they are if they were read. They are refused for the allowance.
    for body in [b"\x00\x01 not json".to_vec(), vec![b'{'; 3 * 1024 * 1024]] {
        let (status, answer) = world
            .harness
            .send(&world.edge, Method::POST, ROOT_PATH, body)
            .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(refusal(&answer).reason, Reason::RateLimited);
    }
}

#[tokio::test]
async fn a_request_that_is_refused_for_another_reason_is_charged_all_the_same() {
    let world = World::start_with_admission(AdmissionLimits {
        edge: slow(10),
        agent: slow(2),
        gateway: slow(10),
    })
    .await;
    let h = &world.harness;
    let root = world.root().await;
    // Two requests the service has to read to refuse.
    for _ in 0..2 {
        let (status, answer) = h
            .send(
                &world.specialist,
                Method::POST,
                EXCHANGE_PATH,
                b"not json".to_vec(),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(refusal(&answer).reason, Reason::MalformedRequest);
    }
    // They were the allowance. An exchange that would have been minted is not.
    let (status, answer) = h
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(root.access_token, None),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refusal(&answer).reason, Reason::RateLimited);
    assert_eq!(h.records().len(), 1, "only the root was minted");
}

#[tokio::test]
async fn one_callers_spent_allowance_is_not_anothers() {
    let world = World::start_with_admission(AdmissionLimits {
        edge: slow(10),
        agent: slow(1),
        gateway: slow(10),
    })
    .await;
    let h = &world.harness;
    let root = world.root().await;
    let exchange = exchange_body(root.access_token, None);

    let (status, answer) = h.post(&world.specialist, EXCHANGE_PATH, &exchange).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&answer)
    );
    let (status, answer) = h.post(&world.specialist, EXCHANGE_PATH, &exchange).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refusal(&answer).reason, Reason::RateLimited);

    // The same workload in another pod has an allowance of its own: its exchange is minted.
    let sibling = h.workload(&world.specialist.id, pod(22));
    let (status, answer) = h.post(&sibling, EXCHANGE_PATH, &exchange).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&answer)
    );
    // So has every other workload: the edge still opens a tree.
    world.root_on(2).await;
    // The pod that spent its own is still refused.
    let (status, _) = h.post(&world.specialist, EXCHANGE_PATH, &exchange).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_gateway_is_charged_for_what_it_forwards_and_the_agent_it_names_is_not() {
    let world = World::start_with_admission(AdmissionLimits {
        edge: slow(10),
        agent: slow(1),
        gateway: slow(2),
    })
    .await;
    let h = &world.harness;
    let root = world.self_root().await;
    let forwarded = exchange_body(
        root.access_token.clone(),
        Some(world.actor_for(&world.specialist)),
    );

    // The gateway has two requests and the agent one. Both of the gateway's are forwarded for
    // the specialist: had they been charged to the specialist, the second would be refused.
    for n in 1..=2 {
        let (status, answer) = h.post(&world.egress, EXCHANGE_PATH, &forwarded).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "request {n}: {}",
            String::from_utf8_lossy(&answer)
        );
    }
    let (status, answer) = h.post(&world.egress, EXCHANGE_PATH, &forwarded).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refusal(&answer).reason, Reason::RateLimited);
    let line = line_for(&trace_of(&answer));
    assert!(
        line.contains("the caller has spent its allowance as a forwarding gateway"),
        "{line}"
    );

    // The specialist's own allowance is whole. A gateway that names an agent spends nothing of
    // that agent's, so a gateway cannot be used to keep an agent out.
    let (status, answer) = h
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(root.access_token, None),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&answer)
    );
}

#[tokio::test]
async fn a_caller_off_the_allowlist_is_refused_by_the_allowlist_however_often_it_asks() {
    let world = World::start_with_admission(each(1)).await;
    let h = &world.harness;
    // The stranger is not counted: it has no allowance to spend, and every answer is the
    // allowlist's. An agent asking for a route that is not its own is answered the same way.
    for n in 1..=5 {
        for (who, path) in [
            (&world.stranger, ROOT_PATH),
            (&world.stranger, EXCHANGE_PATH),
            (&world.specialist, ROOT_PATH),
            (&world.edge, EXCHANGE_PATH),
        ] {
            let (status, answer) = h.send(who, Method::POST, path, b"{}".to_vec()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "request {n} to {path}");
            assert_eq!(refusal(&answer).reason, Reason::RouteForbidden);
        }
    }
    // None of that spent the allowance the edge and the specialist have on their own routes.
    let root = world.root().await;
    let (status, answer) = h
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(root.access_token, None),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&answer)
    );
}

#[tokio::test]
async fn the_routes_that_mint_nothing_cost_no_allowance_and_need_none() {
    let world = World::start_with_admission(each(1)).await;
    let h = &world.harness;
    // Reading does not spend the allowance.
    for _ in 0..5 {
        for path in [HEALTH_PATH, KEYS_PATH] {
            let (status, _) = h.send(&world.edge, Method::GET, path, Vec::new()).await;
            assert_eq!(status, StatusCode::OK, "{path}");
        }
    }
    world.root().await;
    let (status, _) = h
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), 2))
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    // And a caller whose allowance is spent can still read: a verifier is not cut off from the
    // keys because it asked for too many tokens.
    for path in [HEALTH_PATH, KEYS_PATH] {
        let (status, _) = h.send(&world.edge, Method::GET, path, Vec::new()).await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn the_gateways_client_is_told_the_reason_and_the_wait_and_asks_once() {
    let world = World::start_with_admission(AdmissionLimits {
        edge: slow(10),
        agent: slow(1),
        gateway: slow(10),
    })
    .await;
    let root = world.root().await;
    let request = exchange_body(root.access_token, None);
    let client = world.harness.token_client(&world.specialist);
    let soon = || tokio::time::Instant::now() + PATIENCE;

    client.exchange(&request, soon()).await.unwrap();
    // The client that a gateway calls the service with reads the throttle as the service's
    // own refusal, with the wait, which the gateway's request path answers as unavailable
    // (`tatarus-extproc`). It does not ask again by itself.
    match client.exchange(&request, soon()).await {
        Err(CallError::Refused(refused)) => {
            assert_eq!(refused.reason, Reason::RateLimited);
            assert_eq!(refused.stage, Stage::Admit);
            let wait = refused.retry_after_secs.unwrap();
            assert!((58..=60).contains(&wait), "{wait}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        world.harness.records().len(),
        2,
        "the root and one exchange"
    );
}

#[tokio::test]
async fn an_allowance_comes_back_with_time() {
    // One request at once, and one more every half second.
    const EVERY: Duration = Duration::from_millis(500);
    let world = World::start_with_admission(AdmissionLimits {
        edge: Allowance::new(1, 120).unwrap(),
        agent: slow(1),
        gateway: slow(1),
    })
    .await;
    let h = &world.harness;

    let before_first = Instant::now();
    world.root_on(1).await;
    let (status, answer) = h
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), 2))
        .await;
    let after_second = Instant::now();
    if status == StatusCode::OK {
        // Only a machine that took half a second over two requests can see this, and then it
        // is right: the allowance had come back.
        assert!(after_second.duration_since(before_first) >= EVERY);
        let _: TokenResponse = serde_json::from_slice(&answer).unwrap();
        return;
    }
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refusal(&answer).retry_after_secs, Some(1));

    // The first request was charged before `after_second`, so half a second after that the
    // allowance holds a request again, whatever the machine did in between.
    tokio::time::sleep_until((after_second + EVERY + Duration::from_millis(50)).into()).await;
    world.root_on(3).await;
}
