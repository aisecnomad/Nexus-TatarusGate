//! The Token Service client against the real endpoint over mutual TLS, and against a scripted
//! service that answers the way no correct service would.
//!
//! What is under test is what a gateway relies on: the token it gets has been checked for what
//! the client can check, a refusal is the service's own reason and nothing else, an answer that
//! does not follow the protocol yields no token, a server that is not the pinned identity is sent
//! nothing, and no request is ever repeated.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::Duration;

use http::StatusCode;
use serde_json::{Value, json};
use tatarus_core::{Reason, Stage};
use tatarus_net::{AfterSendError, ClientError};
use tatarus_token_api::wire::{ConfirmationBody, EXCHANGE_PATH, ExchangeBody, TokenResponse};
use tatarus_token_api::{AnswerFault, CallError, TokenServiceClient};
use tokio::time::Instant;

use common::*;

fn soon() -> Instant {
    Instant::now().checked_add(PATIENCE).unwrap()
}

/// A valid exchange against the real endpoint, for a caller that holds a token of its own.
async fn exchange_request(world: &World) -> ExchangeBody {
    let root = world.root().await;
    exchange_body(root.access_token, None)
}

/// A token answer from the real endpoint, as JSON a test can alter member by member.
async fn real_answer(world: &World) -> Value {
    // The planner is under `PerTxnPod` isolation: a second tree needs a pod of its own.
    let root = world.root_on(40).await;
    let (status, body) = world
        .harness
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(root.access_token, None),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn root_client_checks_the_requested_destination_key_and_limits() {
    let world = World::start().await;
    let reply = world.root().await;
    let scripted = world
        .harness
        .scripted(Canned::json(
            StatusCode::OK,
            serde_json::to_vec(&reply).unwrap(),
        ))
        .await;
    let client = TokenServiceClient::new(
        world.edge.client.clone(),
        scripted.address.clone(),
        world.harness.server_id.clone(),
    );
    let request = root_body(tatarus_crypto::sha256(b"planner"), 1);
    let mut other_key = request.clone();
    other_key.agent_cnf = ConfirmationBody::X5tS256(world.edge.thumbprint);
    let mut fewer_hops = request.clone();
    fewer_hops.requested_hops = Some(0);
    let mut shorter_tree = request.clone();
    shorter_tree.requested_tree_ttl_secs = Some(1);
    let other_audience = tatarus_core::ResourceUri::parse("https://other.internal/tool").unwrap();
    for (body, audience) in [
        (&request, &other_audience),
        (&other_key, &reply.audience),
        (&fewer_hops, &reply.audience),
        (&shorter_tree, &reply.audience),
    ] {
        assert!(matches!(
            client.mint_root(body, audience, soon()).await,
            Err(CallError::Protocol(AnswerFault::Body))
        ));
    }
    assert_eq!(scripted.requests(), 4);
}

#[tokio::test]
async fn a_token_comes_back_with_its_audience_its_key_and_its_scope_checked() {
    let world = World::start().await;
    let request = exchange_request(&world).await;
    let client = world.harness.token_client(&world.specialist);

    let issued = client.exchange(&request, soon()).await.unwrap();

    assert_eq!(issued.audience.as_str(), "https://payments.internal/mcp");
    assert_eq!(
        issued.cnf,
        ConfirmationBody::X5tS256(world.specialist.thumbprint)
    );
    assert_eq!(issued.scope, scopes(&["payments:refund"]));
    assert!(
        (1..=60).contains(&issued.expires_in),
        "{}",
        issued.expires_in
    );
    assert_eq!(
        issued.token().split('.').count(),
        3,
        "a compact token has three segments"
    );
    // One root and one exchange were recorded, and the exchange's record is the token's.
    let records = world.harness.records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[1].jti, issued.jti);

    // The token is not in the output of anything a log line prints.
    let shown = format!("{issued:?}");
    assert!(!shown.contains(issued.token()), "{shown}");
    assert!(shown.contains("<redacted>"));
}

#[tokio::test]
async fn a_gateway_that_exchanges_for_an_agent_gets_a_token_bound_to_its_own_certificate() {
    let world = World::start().await;
    let root = world.self_root().await;
    let request = exchange_body(root.access_token, Some(world.actor_for(&world.specialist)));
    let client = world.harness.token_client(&world.egress);

    let issued = client.exchange(&request, soon()).await.unwrap();

    assert_eq!(
        issued.cnf,
        ConfirmationBody::X5tS256(world.egress.thumbprint),
        "the gateway presents the token, so the gateway's key is the one it is bound to"
    );
    assert_eq!(issued.audience.as_str(), "https://payments.internal/mcp");
}

#[tokio::test]
async fn a_refusal_is_the_services_own_reason_and_a_retry_hint_where_it_gave_one() {
    let world = World::start().await;
    let request = exchange_request(&world).await;

    // A workload the catalog does not know.
    let stranger = world.harness.token_client(&world.stranger);
    match stranger.exchange(&request, soon()).await {
        Err(CallError::Refused(refusal)) => {
            assert_eq!(refusal.reason, Reason::RouteForbidden);
            assert_eq!(
                refusal.retry_after_secs, None,
                "a final answer invites no retry"
            );
        }
        other => panic!("{other:?}"),
    }

    // A revocation list that is not current: the service says so, and says when to try again.
    world.harness.set_fresh(false);
    let client = world.harness.token_client(&world.specialist);
    match client.exchange(&request, soon()).await {
        Err(CallError::Refused(refusal)) => {
            assert_eq!(refusal.reason, Reason::StaleFreshness);
            assert!(refusal.retry_after_secs.is_some());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        world.harness.records().len(),
        1,
        "only the root was minted: the refused exchanges cost no record"
    );
}

#[tokio::test]
async fn a_server_that_is_not_the_pinned_identity_is_sent_nothing() {
    let world = World::start().await;
    let request = exchange_request(&world).await;
    // The scripted server proves the Token Service's identity. The client expects another.
    let impostor = world
        .harness
        .scripted(Canned::json(StatusCode::OK, b"{}".to_vec()))
        .await;
    let client = TokenServiceClient::new(
        world.specialist.client.clone(),
        impostor.address.clone(),
        spiffe("tatarus-system", "not-the-token-service"),
    );

    let result = client.exchange(&request, soon()).await;

    assert!(
        matches!(
            result,
            Err(CallError::NotSent(ClientError::IdentityMismatch(_)))
        ),
        "{result:?}"
    );
    assert_eq!(
        impostor.requests(),
        0,
        "the subject token never reached a server that was not the Token Service"
    );
}

#[tokio::test]
async fn a_deadline_that_has_passed_sends_nothing() {
    let world = World::start().await;
    let request = exchange_request(&world).await;
    let client = world.harness.token_client(&world.specialist);

    let result = client.exchange(&request, Instant::now()).await;

    assert!(matches!(result, Err(CallError::NotSent(_))), "{result:?}");
    assert_eq!(world.harness.records().len(), 1, "no exchange was minted");
}

#[tokio::test]
async fn a_request_that_is_over_the_size_the_protocol_allows_is_not_sent() {
    let world = World::start().await;
    let scripted = world
        .harness
        .scripted(Canned::json(StatusCode::OK, b"{}".to_vec()))
        .await;
    let client = TokenServiceClient::new(
        world.specialist.client.clone(),
        scripted.address.clone(),
        world.harness.server_id.clone(),
    );
    let mut request = exchange_request(&world).await;
    request.canonical_request = Some("A".repeat(3 * 1024 * 1024));

    let result = client.exchange(&request, soon()).await;

    assert!(matches!(result, Err(CallError::Unencodable)), "{result:?}");
    assert_eq!(scripted.requests(), 0);
}

#[tokio::test]
async fn health_is_what_the_service_reports_and_changes_nothing() {
    let world = World::start().await;
    let client = world.harness.token_client(&world.specialist);

    let health = client.health(soon()).await.unwrap();
    assert_eq!(health.catalog_version, 1);
    assert!(health.revocation_current);
    // The key that signs the tokens has its whole life left at the start.
    assert_eq!(health.working_key_valid_secs, 12 * 60 * 60);

    // A service that cannot mint says so as a refusal, and a caller that polls it for readiness
    // reads that as not ready.
    world.harness.set_fresh(false);
    match client.health(soon()).await {
        Err(CallError::Refused(refusal)) => assert_eq!(refusal.reason, Reason::StaleFreshness),
        other => panic!("{other:?}"),
    }
    assert!(world.harness.records().is_empty());
}

#[tokio::test]
async fn the_keys_are_read_through_the_client_and_what_they_vouch_for_is_the_callers_to_check() {
    let world = World::start().await;
    let client = world.harness.token_client(&world.specialist);

    let keys = client.keys(soon()).await.unwrap();
    assert_eq!(keys.certificates.len(), 1);
    // Nothing about them has been checked: the first signature is over a payload the caller has
    // not seen verify under any root it pinned.
    assert!(!keys.certificates[0].signatures.is_empty());

    // A caller the catalog does not name is refused, as a refusal and not as a certificate list.
    let stranger = world.harness.token_client(&world.stranger);
    match stranger.keys(soon()).await {
        Err(CallError::Refused(refusal)) => assert_eq!(refusal.reason, Reason::RouteForbidden),
        other => panic!("{other:?}"),
    }
    assert!(world.harness.records().is_empty());
}

// ---- A service that does not follow the protocol ---------------------------------------------

fn with(answer: &Value, change: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Vec<u8> {
    let mut answer = answer.clone();
    change(answer.as_object_mut().unwrap());
    serde_json::to_vec(&answer).unwrap()
}

fn refusal_json(reason: Reason) -> Vec<u8> {
    serde_json::to_vec(&tatarus_core::Refusal::new(reason, Stage::Dispatch)).unwrap()
}

#[tokio::test]
async fn an_answer_that_does_not_follow_the_protocol_yields_no_token_and_is_never_asked_again() {
    let world = World::start().await;
    let request = exchange_request(&world).await;
    let real = real_answer(&world).await;
    // The real answer is what the scripted service starts from, so each case below differs from a
    // good answer in the one thing it names.
    let good: TokenResponse = serde_json::from_value(real.clone()).unwrap();
    assert_eq!(good.scope, "payments:refund");

    let ok = StatusCode::OK;
    let padded = {
        let mut bytes = serde_json::to_vec(&real).unwrap();
        bytes.extend(std::iter::repeat_n(b' ', 70 * 1024));
        bytes
    };
    let mut trailing = serde_json::to_vec(&real).unwrap();
    trailing.extend_from_slice(b" x");
    let duplicate = {
        let text = serde_json::to_string(&real).unwrap();
        // A second `scope` member after the first: a parser that keeps the last one would read a
        // scope the first reader never saw.
        text.replacen("\"scope\":", "\"scope\":\"payments:refund\",\"scope\":", 1)
            .into_bytes()
    };
    let cases: Vec<(&str, Canned, AnswerFault)> = vec![
        (
            "wrong content type",
            Canned {
                content_type: Some("text/plain"),
                ..Canned::json(ok, serde_json::to_vec(&real).unwrap())
            },
            AnswerFault::ContentType,
        ),
        (
            "a charset the protocol does not use",
            Canned {
                content_type: Some("application/json; charset=utf-8"),
                ..Canned::json(ok, serde_json::to_vec(&real).unwrap())
            },
            AnswerFault::ContentType,
        ),
        (
            "no content type",
            Canned {
                content_type: None,
                ..Canned::json(ok, serde_json::to_vec(&real).unwrap())
            },
            AnswerFault::ContentType,
        ),
        (
            "an unknown member",
            Canned::json(
                ok,
                with(&real, |m| {
                    m.insert("extra".into(), json!(1));
                }),
            ),
            AnswerFault::Body,
        ),
        (
            "trailing bytes",
            Canned::json(ok, trailing),
            AnswerFault::Body,
        ),
        (
            "a duplicated member",
            Canned::json(ok, duplicate),
            AnswerFault::Body,
        ),
        (
            "a refusal where a token is expected",
            Canned::json(ok, refusal_json(Reason::PolicyDenied)),
            AnswerFault::Body,
        ),
        (
            "an answer over the size bound",
            Canned::json(ok, padded),
            AnswerFault::TooLarge,
        ),
        (
            "a token type that is not Bearer",
            Canned::json(
                ok,
                with(&real, |m| {
                    m.insert("token_type".into(), json!("DPoP"));
                }),
            ),
            AnswerFault::TokenType,
        ),
        (
            "an issued token type that is not an access token",
            Canned::json(
                ok,
                with(&real, |m| {
                    m.insert(
                        "issued_token_type".into(),
                        json!("urn:ietf:params:oauth:token-type:jwt"),
                    );
                }),
            ),
            AnswerFault::TokenType,
        ),
        (
            "a token with two segments",
            Canned::json(
                ok,
                with(&real, |m| {
                    m.insert("access_token".into(), json!("aaa.bbb"));
                }),
            ),
            AnswerFault::TokenShape,
        ),
        (
            "a token that would split a header",
            Canned::json(
                ok,
                with(&real, |m| {
                    m.insert("access_token".into(), json!("aaa.bbb.ccc\r\nX-Evil: 1"));
                }),
            ),
            AnswerFault::TokenShape,
        ),
        (
            "a lifetime of nothing",
            Canned::json(
                ok,
                with(&real, |m| {
                    m.insert("expires_in".into(), json!(0));
                }),
            ),
            AnswerFault::Lifetime,
        ),
        (
            "a lifetime longer than a token may live",
            Canned::json(
                ok,
                with(&real, |m| {
                    m.insert("expires_in".into(), json!(3_600));
                }),
            ),
            AnswerFault::Lifetime,
        ),
        (
            "a scope wider than the one asked for",
            Canned::json(
                ok,
                with(&real, |m| {
                    m.insert("scope".into(), json!("payments:refund payments:admin"));
                }),
            ),
            AnswerFault::Scope,
        ),
        (
            "an empty scope",
            Canned::json(
                ok,
                with(&real, |m| {
                    m.insert("scope".into(), json!(""));
                }),
            ),
            AnswerFault::Scope,
        ),
        (
            "a scope with an empty element",
            Canned::json(
                ok,
                with(&real, |m| {
                    m.insert("scope".into(), json!("payments:refund  payments:refund"));
                }),
            ),
            AnswerFault::Scope,
        ),
        (
            "a refusal under a status its reason does not carry",
            Canned::json(StatusCode::FORBIDDEN, refusal_json(Reason::Unauthenticated)),
            AnswerFault::RefusalStatus,
        ),
        (
            "a gateway's error page",
            Canned {
                content_type: Some("text/html"),
                ..Canned::json(
                    StatusCode::BAD_GATEWAY,
                    b"<html>bad gateway</html>".to_vec(),
                )
            },
            AnswerFault::Status(502),
        ),
        (
            "JSON that is not a refusal under an error status",
            Canned::json(
                StatusCode::BAD_GATEWAY,
                br#"{"message":"bad gateway"}"#.to_vec(),
            ),
            AnswerFault::Status(502),
        ),
        (
            "a redirect",
            Canned::json(StatusCode::FOUND, b"{}".to_vec()),
            AnswerFault::Status(302),
        ),
    ];

    let scripted = world.harness.scripted(Canned::json(ok, Vec::new())).await;
    let client = TokenServiceClient::new(
        world.specialist.client.clone(),
        scripted.address.clone(),
        world.harness.server_id.clone(),
    );
    // The control: the unaltered answer is accepted, so a case that is refused below is refused
    // for the one thing it changes.
    scripted.say(Canned::json(ok, serde_json::to_vec(&real).unwrap()));
    let accepted = client.exchange(&request, soon()).await.unwrap();
    assert_eq!(accepted.scope, scopes(&["payments:refund"]));
    for (label, canned, expected) in cases {
        let before = scripted.requests();
        scripted.say(canned);
        let result = client.exchange(&request, soon()).await;
        assert!(
            matches!(&result, Err(CallError::Protocol(fault)) if *fault == expected),
            "{label}: {result:?}"
        );
        assert_eq!(
            scripted.requests(),
            before + 1,
            "{label}: an answer that is wrong is not a reason to ask again"
        );
    }
}

#[tokio::test]
async fn a_refusal_from_a_scripted_service_is_read_when_its_status_is_the_reasons_own() {
    let world = World::start().await;
    let request = exchange_request(&world).await;
    let scripted = world
        .harness
        .scripted(Canned::json(
            StatusCode::TOO_MANY_REQUESTS,
            refusal_json(Reason::RateLimited),
        ))
        .await;
    let client = TokenServiceClient::new(
        world.specialist.client.clone(),
        scripted.address.clone(),
        world.harness.server_id.clone(),
    );

    match client.exchange(&request, soon()).await {
        Err(CallError::Refused(refusal)) => {
            assert_eq!(refusal.reason, Reason::RateLimited);
            assert!(refusal.retry_after_secs.is_some());
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_service_that_answers_after_the_deadline_leaves_the_call_unknown_and_is_not_retried() {
    let world = World::start().await;
    let request = exchange_request(&world).await;
    let scripted = world
        .harness
        .scripted(Canned {
            delay: Duration::from_secs(5),
            ..Canned::json(StatusCode::OK, b"{}".to_vec())
        })
        .await;
    let client = TokenServiceClient::new(
        world.specialist.client.clone(),
        scripted.address.clone(),
        world.harness.server_id.clone(),
    );

    let result = client
        .exchange(
            &request,
            Instant::now()
                .checked_add(Duration::from_millis(300))
                .unwrap(),
        )
        .await;

    assert!(
        matches!(
            result,
            Err(CallError::Unknown(ClientError::AfterSend(
                AfterSendError::Deadline
            )))
        ),
        "{result:?}"
    );
    // The request did arrive: the call may have been charged, so it is not repeated here.
    assert_eq!(scripted.requests(), 1);
}
