//! The processing server over the wire: Envoy's two filters played by a
//! gRPC client on mutual TLS, the gates real (`tatarus_envoy`,
//! `tatarus_extproc`, `tatarus_pep`), the dispatch intent and outcome on
//! signed WAL replicas, and the Engine, Token Service and response path
//! scripted behind the gateway.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use bytes::Bytes;
use common::envoy::{
    BACKEND_BODY, CALLER_BODY, CANONICAL_BODY, Client, Harness, ROUTE, Script, agent,
    caller_headers, check_request, check_request_as_map, check_request_bytes, check_request_to,
    denial_mark_of, eventually, local_reply_headers, request_body, request_headers,
    request_headers_with, request_headers_with_bytes, response_body, response_headers, tag_of,
};
use common::spiffe;
use prost::Message;
use tatarus_core::{Clock, Outcome};
use tatarus_dispatch_record::OutcomeRecord;
use tatarus_extproc_server::proto::{
    CheckRequest, CheckResponse, HttpResponse, ProcessingRequest, ProcessingResponse,
    Response as EnvoyResponse, response_status, rpc_code,
};
use tatarus_extproc_server::{Code, GrpcLimits, ServerSettings};

fn allowed(response: &tatarus_extproc_server::proto::CheckResponse) -> bool {
    matches!(response.http_response, Some(HttpResponse::OkResponse(_)))
}

fn denied_status(response: &tatarus_extproc_server::proto::CheckResponse) -> i32 {
    match &response.http_response {
        Some(HttpResponse::DeniedResponse(denied)) => denied.status.map_or(0, |s| s.code),
        other => panic!("not denied: {other:?}"),
    }
}

fn denied_body(response: &tatarus_extproc_server::proto::CheckResponse) -> &str {
    match &response.http_response {
        Some(HttpResponse::DeniedResponse(denied)) => denied.body.as_str(),
        other => panic!("not denied: {other:?}"),
    }
}

fn immediate_status(
    response: &tatarus_extproc_server::proto::ProcessingResponse,
) -> (i32, Vec<u8>) {
    match &response.response {
        Some(EnvoyResponse::ImmediateResponse(immediate)) => (
            immediate.status.map_or(0, |s| s.code),
            immediate.body.clone(),
        ),
        other => panic!("not an immediate response: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_is_checked_forwarded_and_its_response_released() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;

    // ext_authz: gates 1 to 3.
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    assert_eq!(check.status, 0);
    let response = check.message.expect("a CheckResponse");
    assert_eq!(response.status.as_ref().map(|s| s.code), Some(rpc_code::OK));
    let Some(HttpResponse::OkResponse(ok)) = &response.http_response else {
        panic!("not allowed: {response:?}");
    };
    assert!(
        ok.headers_to_remove.iter().any(|h| h == "authorization"),
        "the caller's credential is stripped before the backend: {ok:?}"
    );
    // The gates decided a `POST`. A header that asks a framework to run another
    // method in its place does not reach the backend.
    for name in [
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
    ] {
        assert!(
            ok.headers_to_remove.iter().any(|h| h == name),
            "{name} is not removed"
        );
    }
    assert!(!ok.headers_to_remove.iter().any(|h| h == "x-tatarus-call"));
    let tag = tag_of(&response);
    assert_eq!(tag.len(), 32);
    assert_eq!(harness.server.waiting(), 1);

    // ext_proc: the stream for the same request.
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let headers_reply = stream.next().await.expect("a headers response");
    let Some(EnvoyResponse::RequestHeaders(h)) = headers_reply.response else {
        panic!("{headers_reply:?}");
    };
    assert_eq!(h.response.unwrap().status, response_status::CONTINUE);
    assert_eq!(harness.server.waiting(), 0, "the stream took the call");

    stream.send(&request_body(CALLER_BODY)).await;
    let body_reply = stream.next().await.expect("a body response");
    let Some(EnvoyResponse::RequestBody(b)) = body_reply.response else {
        panic!("{body_reply:?}");
    };
    let common = b.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    let mutation = common.body_mutation.unwrap().mutation.unwrap();
    assert_eq!(
        mutation,
        tatarus_extproc_server::proto::Mutation::Body(CANONICAL_BODY.to_vec()),
        "what is forwarded is what the Engine authorised, not what the caller sent"
    );
    let headers = common.header_mutation.unwrap();
    let set: Vec<(String, Vec<u8>)> = headers
        .set_headers
        .iter()
        .map(|o| {
            let h = o.header.as_ref().unwrap();
            (h.key.clone(), h.bytes().to_vec())
        })
        .collect();
    assert!(
        set.contains(&(
            "authorization".to_owned(),
            b"Bearer short-lived-backend-jwt-001".to_vec()
        )),
        "the exchanged credential is set: {set:?}"
    );
    assert!(
        set.contains(&(
            "content-length".to_owned(),
            CANONICAL_BODY.len().to_string().into_bytes()
        )),
        "the length of the replaced body: {set:?}"
    );
    assert!(
        headers.remove_headers.iter().any(|h| h == "x-tatarus-call"),
        "the tag does not reach the backend: {:?}",
        headers.remove_headers
    );

    // The backend answers.
    stream.send(&response_headers("200")).await;
    let reply = stream.next().await.expect("a response headers response");
    assert!(matches!(
        reply.response,
        Some(EnvoyResponse::ResponseHeaders(_))
    ));
    stream.send(&response_body(BACKEND_BODY)).await;
    let reply = stream.next().await.expect("a response body response");
    let Some(EnvoyResponse::ResponseBody(b)) = reply.response else {
        panic!("{reply:?}");
    };
    let common = b.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    assert_eq!(
        common.body_mutation.unwrap().mutation.unwrap(),
        tatarus_extproc_server::proto::Mutation::Body(BACKEND_BODY.to_vec())
    );
    assert_eq!(stream.finish().await, 0);

    // What is left behind: a durable intent and outcome, nothing to settle.
    {
        let seen = harness.gateway.seen();
        assert_eq!(
            seen.bodies,
            vec![CALLER_BODY.to_vec()],
            "the ports saw the caller's body"
        );
        assert_eq!(seen.exchanges, 1);
        assert!(
            seen.settled.is_empty(),
            "nothing was orphaned: {:?}",
            seen.settled
        );
        assert_eq!(seen.records.len(), 1);
        assert!(
            matches!(seen.records[0], OutcomeRecord::Durable(_)),
            "{:?}",
            seen.records
        );
        assert_eq!(seen.responses.len(), 1);
        assert_eq!(seen.responses[0].status, 200);
    }
    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    // The released call's reservation reached the gateway once, under the
    // operation its outcome was recorded under: `Gateway::delivered` is how
    // a deployment settles the route's slot.
    {
        let seen = harness.gateway.seen();
        assert_eq!(seen.delivered.len(), 1, "{:?}", seen.delivered);
        assert_eq!(
            seen.delivered[0].0,
            sorted.outcomes[0].statement().operation_id
        );
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_without_a_credential_is_refused_at_check_and_leaves_nothing_waiting() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let headers: Vec<(&str, &str)> = caller_headers()
        .into_iter()
        .filter(|(k, _)| *k != "authorization")
        .collect();
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &headers,
        ))
        .await;
    let response = check.message.unwrap();
    assert_eq!(
        response.status.as_ref().map(|s| s.code),
        Some(rpc_code::PERMISSION_DENIED)
    );
    assert_eq!(denied_status(&response), 401);
    assert_eq!(harness.server.waiting(), 0);
    assert!(harness.gateway.seen().settled.is_empty());
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_the_filter_does_not_name_is_refused() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            None,
            &caller_headers(),
        ))
        .await;
    assert_eq!(denied_status(&check.message.unwrap()), 403);
    // A route the gateway does not know fails the route rules.
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some("unknown-route"),
            &caller_headers(),
        ))
        .await;
    assert_eq!(denied_status(&check.message.unwrap()), 403);
    assert_eq!(harness.server.waiting(), 0);
    harness.stop().await;
}

/// Gates 4 to 6 govern the body. A caller with a valid credential and an
/// allowed body must not reach another path of the backend, add a query, or
/// use another method: Envoy forwards those as sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_is_not_a_post_to_the_backends_resource_path_is_refused_at_check() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    for (method, path) in [
        ("POST", "/admin"),
        ("POST", "/mcp/admin"),
        ("POST", "/mcp?force=true"),
        ("POST", "/mcp/"),
        ("GET", "/mcp"),
        ("DELETE", "/mcp"),
    ] {
        let check = envoy
            .check(&check_request_to(
                Some(harness.caller_certificate()),
                Some(ROUTE),
                method,
                path,
                &caller_headers(),
            ))
            .await;
        let response = check.message.unwrap();
        assert_eq!(denied_status(&response), 403, "{method} {path}");
    }
    // Nothing was admitted, so nothing waits and nothing is owed.
    assert_eq!(harness.server.waiting(), 0);
    assert!(harness.gateway.seen().settled.is_empty());
    // The same caller, credential and route are admitted at the resource's
    // path, so each refusal above was for the method or the path.
    let check = envoy
        .check(&check_request_to(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            "POST",
            "/mcp",
            &caller_headers(),
        ))
        .await;
    assert!(allowed(&check.message.unwrap()));
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_from_another_trust_domain_yields_no_caller() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let foreign = tatarus_devpki::DevCa::generate(
        &tatarus_core::TrustDomain::parse("other.example").unwrap(),
    )
    .unwrap();
    let issued = foreign
        .issue_workload(
            &tatarus_core::SpiffeId::parse("spiffe://other.example/ns/payments/sa/agent").unwrap(),
            None,
            Duration::from_secs(3600),
            harness.clock.now(),
        )
        .unwrap();
    let certificate = tatarus_extproc_server::peer::percent_encode(issued.cert_chain_pem());
    let check = envoy
        .check(&check_request(
            Some(certificate),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    assert_eq!(denied_status(&check.message.unwrap()), 401);
    assert_eq!(harness.server.waiting(), 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_without_an_admitted_call_is_refused_closed() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let mut stream = envoy.process().await;
    // A tag nobody issued.
    stream.send(&request_headers(&"a".repeat(32), "/mcp")).await;
    let reply = stream.next().await.expect("an immediate response");
    let (status, _body) = immediate_status(&reply);
    assert_eq!(status, 403);
    assert_eq!(stream.finish().await, 0);

    // No tag at all.
    let mut stream = envoy.process().await;
    stream
        .send(&tatarus_extproc_server::proto::ProcessingRequest {
            request: Some(EnvoyResponseKindRequest::headers_without_tag()),
            observability_mode: false,
            protocol_config: None,
        })
        .await;
    let reply = stream.next().await.expect("an immediate response");
    assert_eq!(immediate_status(&reply).0, 403);
    assert_eq!(stream.finish().await, 0);
    assert_eq!(harness.gateway.seen().exchanges, 0);
    harness.stop().await;
}

/// A `Check` with no credential, which gate 1 denies `401`.
async fn deny_without_credential(harness: &Harness, envoy: &mut Client) -> CheckResponse {
    let headers: Vec<(&str, &str)> = caller_headers()
        .into_iter()
        .filter(|(k, _)| *k != "authorization")
        .collect();
    envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &headers,
        ))
        .await
        .message
        .unwrap()
}

/// The reply that lets a denial's local reply through: `CONTINUE`, the mark
/// removed, nothing else changed.
fn assert_passed_without_its_mark(reply: &ProcessingResponse) {
    let Some(EnvoyResponse::ResponseHeaders(headers)) = &reply.response else {
        panic!("not a response-headers reply: {reply:?}");
    };
    let common = headers.response.as_ref().expect("a common response");
    assert_eq!(common.status, response_status::CONTINUE);
    assert!(common.body_mutation.is_none());
    let mutation = common.header_mutation.as_ref().expect("the mark removed");
    assert!(mutation.set_headers.is_empty());
    assert_eq!(mutation.remove_headers, vec!["x-tatarus-denial".to_owned()]);
}

/// Opens a stream, sends `message` as its first, and expects the stream
/// refused `403`.
async fn assert_refused_first(envoy: &mut Client, message: &ProcessingRequest) {
    let mut stream = envoy.process().await;
    stream.send(message).await;
    let reply = stream.next().await.expect("an immediate response");
    assert_eq!(immediate_status(&reply).0, 403);
    assert_eq!(stream.finish().await, 0);
}

/// Envoy sends a denial's local reply through the `ext_proc` filter, on a
/// stream whose first message is the response. Answered as any response
/// with no forwarded call, the caller got `403` where `Check` denied `401`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_denial_reaches_the_caller_with_its_own_status() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;

    let response = deny_without_credential(&harness, &mut envoy).await;
    assert_eq!(denied_status(&response), 401);
    let mark = denial_mark_of(&response).expect("the denial is marked");
    assert_eq!(mark.len(), 32);
    let mut stream = envoy.process().await;
    stream
        .send(&local_reply_headers(
            "401",
            &[("x-tatarus-denial", &mark)],
            true,
        ))
        .await;
    assert_passed_without_its_mark(&stream.next().await.expect("a reply"));
    assert_eq!(stream.finish().await, 0);

    // A reply with a body, as Envoy's local reply mapper may write one:
    // the body is Envoy's, and passes as it is.
    let mark = denial_mark_of(&deny_without_credential(&harness, &mut envoy).await).unwrap();
    let mut stream = envoy.process().await;
    stream
        .send(&local_reply_headers(
            "401",
            &[("x-tatarus-denial", &mark), ("content-type", "text/plain")],
            false,
        ))
        .await;
    assert_passed_without_its_mark(&stream.next().await.expect("a reply"));
    stream.send(&response_body(b"denied")).await;
    let reply = stream.next().await.expect("a reply");
    let Some(EnvoyResponse::ResponseBody(body)) = &reply.response else {
        panic!("not a response-body reply: {reply:?}");
    };
    let common = body.response.as_ref().expect("a common response");
    assert_eq!(common.status, response_status::CONTINUE);
    assert!(common.body_mutation.is_none());
    assert!(common.header_mutation.is_none());
    assert_eq!(stream.finish().await, 0);

    {
        let seen = harness.gateway.seen();
        assert_eq!(seen.exchanges, 0);
        assert!(seen.bodies.is_empty());
        assert!(seen.records.is_empty());
        assert!(seen.responses.is_empty());
    }
    assert_eq!(harness.server.waiting(), 0);
    harness.stop().await;
}

/// Only a reply that carries one live mark, with the status its denial
/// had, passes. A backend's answer whose request skipped the server has no
/// mark, and a mark is good for one stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_with_no_request_and_no_live_denial_mark_is_refused() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;

    // No mark.
    assert_refused_first(&mut envoy, &local_reply_headers("200", &[], false)).await;
    // A mark nobody issued.
    let forged = "a".repeat(32);
    assert_refused_first(
        &mut envoy,
        &local_reply_headers("401", &[("x-tatarus-denial", &forged)], true),
    )
    .await;

    // A mark already used.
    let mark = denial_mark_of(&deny_without_credential(&harness, &mut envoy).await).unwrap();
    let used = local_reply_headers("401", &[("x-tatarus-denial", &mark)], true);
    let mut stream = envoy.process().await;
    stream.send(&used).await;
    assert_passed_without_its_mark(&stream.next().await.expect("a reply"));
    assert_eq!(stream.finish().await, 0);
    assert_refused_first(&mut envoy, &used).await;

    // A live mark on a response with another status, and the mark is spent.
    let mark = denial_mark_of(&deny_without_credential(&harness, &mut envoy).await).unwrap();
    assert_refused_first(
        &mut envoy,
        &local_reply_headers("200", &[("x-tatarus-denial", &mark)], false),
    )
    .await;
    assert_refused_first(
        &mut envoy,
        &local_reply_headers("401", &[("x-tatarus-denial", &mark)], true),
    )
    .await;

    // The mark twice in one reply.
    let mark = denial_mark_of(&deny_without_credential(&harness, &mut envoy).await).unwrap();
    assert_refused_first(
        &mut envoy,
        &local_reply_headers(
            "401",
            &[("x-tatarus-denial", &mark), ("x-tatarus-denial", &mark)],
            true,
        ),
    )
    .await;

    // A request after a denial's reply on the same stream takes no call.
    let mark = denial_mark_of(&deny_without_credential(&harness, &mut envoy).await).unwrap();
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    stream
        .send(&local_reply_headers(
            "401",
            &[("x-tatarus-denial", &mark)],
            false,
        ))
        .await;
    assert_passed_without_its_mark(&stream.next().await.expect("a reply"));
    stream.send(&request_headers(&tag, "/mcp")).await;
    let reply = stream.next().await.expect("an immediate response");
    assert_eq!(immediate_status(&reply).0, 403);
    assert_eq!(stream.finish().await, 0);
    assert!(harness.gateway.seen().bodies.is_empty());
    harness.stop().await;
}

/// A mark lives as long as an admitted call waits for its stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_denial_mark_expires_with_the_pending_lifetime() {
    let harness = Harness::start_with(Script::default(), |settings| ServerSettings {
        pending_lifetime: Duration::from_millis(100),
        ..settings
    })
    .await;
    let mut envoy = harness.envoy().await;
    let mark = denial_mark_of(&deny_without_credential(&harness, &mut envoy).await).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_refused_first(
        &mut envoy,
        &local_reply_headers("401", &[("x-tatarus-denial", &mark)], true),
    )
    .await;
    harness.stop().await;
}

/// The marks waiting are bounded: past the bound a denial still goes out,
/// unmarked, and its reply is refused `403`: still a refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn past_the_bound_a_denial_goes_out_unmarked() {
    let harness = Harness::start_with(Script::default(), |settings| ServerSettings {
        max_in_flight: 1,
        ..settings
    })
    .await;
    let mut envoy = harness.envoy().await;
    for _ in 0..16 {
        let response = deny_without_credential(&harness, &mut envoy).await;
        assert!(denial_mark_of(&response).is_some());
    }
    let response = deny_without_credential(&harness, &mut envoy).await;
    assert_eq!(denied_status(&response), 401);
    assert_eq!(denial_mark_of(&response), None);
    assert_refused_first(&mut envoy, &local_reply_headers("401", &[], true)).await;
    harness.stop().await;
}

/// Builders for messages the harness has no reason to send otherwise.
struct EnvoyResponseKindRequest;

impl EnvoyResponseKindRequest {
    fn headers_without_tag() -> tatarus_extproc_server::proto::Request {
        tatarus_extproc_server::proto::Request::RequestHeaders(common::envoy::headers_message(
            &[(":method", "POST"), (":path", "/mcp")],
            false,
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_for_another_request_than_the_admitted_one_abandons_the_call() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/other")).await;
    let reply = stream.next().await.expect("an immediate response");
    assert_eq!(immediate_status(&reply).0, 403);
    assert_eq!(stream.finish().await, 0);
    assert!(
        eventually(|| harness.gateway.seen().settled.len() == 1).await,
        "the admitted call's reservation is handed back"
    );
    // A second stream with the same tag finds nothing: the tag was spent.
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    assert_eq!(immediate_status(&stream.next().await.unwrap()).0, 403);
    assert_eq!(stream.finish().await, 0);
    assert_eq!(harness.gateway.seen().exchanges, 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admitted_call_whose_stream_never_comes_is_abandoned() {
    let harness = Harness::start_with(Script::default(), |mut settings| {
        settings.pending_lifetime = Duration::from_millis(200);
        settings
    })
    .await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    assert!(allowed(&check.message.unwrap()));
    assert_eq!(harness.server.waiting(), 1);
    assert!(eventually(|| harness.gateway.seen().settled.len() == 1).await);
    harness.server.sweep();
    assert_eq!(harness.server.waiting(), 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_in_observability_mode_is_refused_before_the_engine() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    let mut headers = request_headers(&tag, "/mcp");
    headers.observability_mode = true;
    stream.send(&headers).await;
    // Observability is refused on the first message that carries it, before
    // any CONTINUE: Envoy would ignore a later processor reply.
    assert!(
        stream.next().await.is_none(),
        "observability must end the stream rather than continue it"
    );
    assert_eq!(stream.finish().await, 9);
    {
        let seen = harness.gateway.seen();
        assert_eq!(seen.exchanges, 0, "no credential was minted");
        assert_eq!(seen.settled.len(), 1, "the reservation came back");
    }
    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert!(
        sorted.intents.is_empty() && sorted.outcomes.is_empty(),
        "nothing was written to the WAL"
    );
    harness.stop().await;
}

/// Envoy ignores processor answers once a stream is in observability mode.
/// A flag set on the response, after the request was forwarded, must end the
/// stream rather than release the backend body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observability_mode_on_the_response_ends_the_stream_without_releasing_it() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let headers_reply = stream.next().await.expect("a headers response");
    assert!(matches!(
        headers_reply.response,
        Some(EnvoyResponse::RequestHeaders(_))
    ));
    stream.send(&request_body(CALLER_BODY)).await;
    let body_reply = stream.next().await.expect("a body response");
    assert!(matches!(
        body_reply.response,
        Some(EnvoyResponse::RequestBody(_))
    ));

    let mut response = response_headers("200");
    response.observability_mode = true;
    stream.send(&response).await;
    assert!(
        stream.next().await.is_none(),
        "a response in observability mode must not be continued"
    );
    assert_eq!(stream.finish().await, 9);
    harness.stop().await;
}

/// Envoy sends no request body in `NONE` mode, forwards the headers and then
/// the body in pieces in `STREAMED` and `BUFFERED_PARTIAL` mode, and waits
/// for no reply in `FULL_DUPLEX_STREAMED` mode: after the request headers'
/// `CONTINUE` the request reaches the backend before any whole body is
/// decided. A stream whose reported body modes are not BUFFERED both ways, or
/// that reports none, is refused at its request headers, before any
/// `CONTINUE`, so no request leaves without the Engine's decision. The stream
/// sends nothing after the headers, as Envoy in `NONE` mode would not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_whose_bodies_are_not_buffered_is_refused_at_its_request_headers() {
    use tatarus_extproc_server::proto::{ProtocolConfiguration, body_send_mode};
    const BUFFERED: i32 = body_send_mode::BUFFERED;
    let reported = |request_body_mode, response_body_mode| {
        Some(ProtocolConfiguration {
            request_body_mode,
            response_body_mode,
            send_body_without_waiting_for_header_response: false,
        })
    };
    // The route is configured BUFFERED both ways, so the last case, a
    // stream that reports no modes, is refused for not saying so and not
    // because of the route.
    let cases = [
        reported(body_send_mode::NONE, BUFFERED),
        reported(body_send_mode::STREAMED, BUFFERED),
        reported(body_send_mode::BUFFERED_PARTIAL, BUFFERED),
        reported(body_send_mode::FULL_DUPLEX_STREAMED, BUFFERED),
        reported(99, BUFFERED),
        reported(BUFFERED, body_send_mode::NONE),
        reported(BUFFERED, body_send_mode::STREAMED),
        None,
    ];
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    for (index, protocol) in cases.into_iter().enumerate() {
        let check = envoy
            .check(&check_request(
                Some(harness.caller_certificate()),
                Some(ROUTE),
                &caller_headers(),
            ))
            .await;
        let tag = tag_of(&check.message.unwrap());
        let mut headers = request_headers(&tag, "/mcp");
        headers.protocol_config = protocol;
        let mut stream = envoy.process().await;
        stream.send(&headers).await;
        let reply = stream.next().await.expect("a reply to the request headers");
        // No body has been read, so there is no JSON-RPC id to answer: the
        // refusal is the same bare `403` as any other request-headers refusal.
        let (status, _body) = immediate_status(&reply);
        assert_eq!(status, 403, "{protocol:?}: refused, not CONTINUE");
        assert_eq!(stream.finish().await, 0);
        assert!(
            eventually(|| harness.gateway.seen().settled.len() == index + 1).await,
            "{protocol:?}: the reservation came back"
        );
    }
    assert_eq!(harness.server.waiting(), 0, "every admitted call was spent");
    assert_eq!(
        harness.gateway.seen().exchanges,
        0,
        "no credential was minted"
    );
    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert!(
        sorted.intents.is_empty() && sorted.outcomes.is_empty(),
        "nothing was written to the WAL"
    );
    harness.stop().await;
}

/// The check above must not refuse what the server serves: a stream that
/// reports BUFFERED both ways is answered `CONTINUE` at its headers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_buffered_stream_is_continued_at_its_request_headers() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let headers = request_headers(&tag, "/mcp");
    assert!(
        headers.protocol_config.is_some(),
        "the fixture reports its modes, as Envoy does"
    );
    let mut stream = envoy.process().await;
    stream.send(&headers).await;
    let reply = stream.next().await.expect("a reply to the request headers");
    let Some(EnvoyResponse::RequestHeaders(common)) = &reply.response else {
        panic!("not CONTINUE on the request headers: {reply:?}");
    };
    assert_eq!(
        common.response.as_ref().map(|r| r.status),
        Some(response_status::CONTINUE)
    );
    drop(stream);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_engine_refusal_answers_the_caller_with_its_request_id() {
    let harness = Harness::start(Script {
        engine_refuses: true,
        ..Script::default()
    })
    .await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let _continue = stream.next().await.unwrap();
    stream.send(&request_body(CALLER_BODY)).await;
    let (status, body) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 403);
    let text = String::from_utf8(body).unwrap();
    assert!(text.contains("\"policy_denied\""), "{text}");
    assert!(text.contains("\"id\":1"), "{text}");
    assert_eq!(stream.finish().await, 0);
    {
        let seen = harness.gateway.seen();
        assert_eq!(seen.exchanges, 0);
        assert_eq!(seen.settled.len(), 1);
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_service_outage_forwards_nothing_and_closes_the_intent_not_sent() {
    let harness = Harness::start(Script {
        exchange_down: true,
        ..Script::default()
    })
    .await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let _continue = stream.next().await.unwrap();
    stream.send(&request_body(CALLER_BODY)).await;
    let (status, _) = immediate_status(&stream.next().await.unwrap());
    assert_eq!(status, 503);
    assert_eq!(stream.finish().await, 0);
    {
        let seen = harness.gateway.seen();
        assert_eq!(seen.exchanges, 1);
        assert_eq!(
            seen.records.len(),
            1,
            "the intent was closed: {:?}",
            seen.records
        );
    }
    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::NotSent);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_closes_after_the_forward_records_the_call_unanswered() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let _continue = stream.next().await.unwrap();
    stream.send(&request_body(CALLER_BODY)).await;
    let forward = stream.next().await.unwrap();
    assert!(matches!(
        forward.response,
        Some(EnvoyResponse::RequestBody(_))
    ));
    // Envoy drops the stream: the backend may have acted.
    assert_eq!(stream.finish().await, 0);
    assert!(eventually(|| harness.gateway.seen().records.len() == 1).await);
    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Unknown);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withheld_response_is_an_immediate_response_and_the_outcome_is_recorded() {
    let harness = Harness::start(Script {
        withhold_response: true,
        ..Script::default()
    })
    .await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let _continue = stream.next().await.unwrap();
    stream.send(&request_body(CALLER_BODY)).await;
    let _forward = stream.next().await.unwrap();
    stream.send(&response_headers("200")).await;
    let _continue = stream.next().await.unwrap();
    stream.send(&response_body(BACKEND_BODY)).await;
    let (status, body) = immediate_status(&stream.next().await.unwrap());
    assert_ne!(status, 200);
    assert!(!body.windows(BACKEND_BODY.len()).any(|w| w == BACKEND_BODY));
    assert_eq!(stream.finish().await, 0);
    {
        let seen = harness.gateway.seen();
        assert_eq!(seen.records.len(), 1);
        assert_eq!(seen.settled.len(), 0, "{:?}", seen.settled);
        assert!(
            seen.delivered.is_empty(),
            "a withheld response is not delivered: {:?}",
            seen.delivered
        );
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_workload_that_is_not_envoy_gets_nothing() {
    let harness = Harness::start(Script::default()).await;
    let mut other = harness.client_as(&agent()).await;
    let check = other
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    assert_eq!(check.status, i32::from(Code::PERMISSION_DENIED.value()));
    assert!(check.message.is_none());
    let mut also = harness.client_as(&spiffe("gateway", "not-envoy")).await;
    let check = also
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    assert_eq!(check.status, i32::from(Code::PERMISSION_DENIED.value()));
    assert_eq!(harness.server.waiting(), 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_method_an_oversized_frame_and_a_compressed_frame_get_grpc_statuses() {
    let harness = Harness::start_with(Script::default(), |mut settings| {
        // Room for a CheckRequest with a certificate in it, not for a body
        // of 9,000 bytes.
        settings.grpc = GrpcLimits {
            max_message_bytes: 8 * 1024,
        };
        settings
    })
    .await;
    let mut envoy = harness.envoy().await;

    let unknown = envoy
        .unary::<CheckRequest, tatarus_extproc_server::proto::CheckResponse>(
            "/envoy.service.auth.v3.Authorization/Other",
            &CheckRequest::default(),
        )
        .await;
    assert_eq!(unknown.status, i32::from(Code::UNIMPLEMENTED.value()));

    // A prefix that claims 16 MiB.
    let mut huge = vec![0_u8];
    huge.extend_from_slice(&(16_u32 * 1024 * 1024).to_be_bytes());
    let (_http, status) = envoy
        .raw(tatarus_extproc_server::proto::CHECK_PATH, Bytes::from(huge))
        .await;
    assert_eq!(status, i32::from(Code::RESOURCE_EXHAUSTED.value()));

    // A frame that says it is compressed.
    let encoded = CheckRequest::default().encode_to_vec();
    let mut compressed = vec![1_u8];
    compressed.extend_from_slice(&u32::try_from(encoded.len()).unwrap().to_be_bytes());
    compressed.extend_from_slice(&encoded);
    let (_http, status) = envoy
        .raw(
            tatarus_extproc_server::proto::CHECK_PATH,
            Bytes::from(compressed),
        )
        .await;
    assert_eq!(status, i32::from(Code::UNIMPLEMENTED.value()));

    // A body message over the limit ends the stream with
    // RESOURCE_EXHAUSTED before it is read, and the admitted call is
    // handed back. (A BUFFERED body is one message; Envoy refuses a body
    // over its own buffer limit with 413 before sending it.)
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let _continue = stream.next().await.unwrap();
    stream.send(&request_body(&vec![b'x'; 9_000])).await;
    assert_eq!(
        stream.finish().await,
        i32::from(Code::RESOURCE_EXHAUSTED.value())
    );
    assert!(eventually(|| harness.gateway.seen().settled.len() == 1).await);
    assert_eq!(harness.gateway.seen().exchanges, 0);
    assert!(harness.gateway.seen().bodies.is_empty());
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_http_request_is_not_a_grpc_call() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let (sender, body) = {
        let (response, sender) = tatarus_extproc_server::grpc::streaming_response(2);
        (sender, response.into_body())
    };
    drop(sender);
    let request =
        http::Request::post("https://processing/envoy.service.auth.v3.Authorization/Check")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(body)
            .unwrap();
    let response = envoy.send_request(request).await;
    assert_eq!(response.status(), 415);
    assert_eq!(response.headers().get("grpc-status"), None);
    harness.stop().await;
}

/// The caller's headers with the MCP transport headers a session-era call
/// carries.
fn caller_headers_with_mcp() -> Vec<(&'static str, &'static str)> {
    let mut headers = caller_headers();
    headers.push(("mcp-protocol-version", "2025-11-25"));
    headers.push(("mcp-session-id", "session-0001"));
    headers
}

/// The header mutation of an `ext_proc` reply that forwards the body.
fn forwarded_mutation(
    reply: &tatarus_extproc_server::proto::ProcessingResponse,
) -> tatarus_extproc_server::proto::HeaderMutation {
    let Some(EnvoyResponse::RequestBody(b)) = &reply.response else {
        panic!("not forwarded: {reply:?}");
    };
    let common = b.response.clone().unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    common.header_mutation.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate_four_reads_the_callers_mcp_headers_from_check_not_the_stripped_stream() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers_with_mcp(),
        ))
        .await;
    let response = check.message.expect("a CheckResponse");
    let Some(HttpResponse::OkResponse(ok)) = &response.http_response else {
        panic!("not allowed: {response:?}");
    };
    for name in ["mcp-protocol-version", "mcp-session-id"] {
        assert!(
            ok.headers_to_remove.iter().any(|h| h == name),
            "Check has Envoy strip {name} at the edge: {ok:?}"
        );
    }
    let tag = tag_of(&response);

    // The stream Envoy opens once it applied that answer carries no MCP
    // header.
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let _continue = stream.next().await.unwrap();
    stream.send(&request_body(CALLER_BODY)).await;
    let reply = stream.next().await.expect("a body response");
    let _forwarded = forwarded_mutation(&reply);
    {
        let seen = harness.gateway.seen();
        assert_eq!(seen.request_headers.len(), 1);
        let given = &seen.request_headers[0];
        for (name, value) in [
            ("mcp-protocol-version", "2025-11-25"),
            ("mcp-session-id", "session-0001"),
        ] {
            let found: Vec<&(String, Vec<u8>)> = given.iter().filter(|(k, _)| k == name).collect();
            assert_eq!(
                found,
                vec![&(name.to_owned(), value.as_bytes().to_vec())],
                "gate 4 reads {name} once, as the caller sent it: {given:?}"
            );
        }
        assert!(
            given
                .iter()
                .any(|(k, v)| k == "x-tatarus-call" && v == tag.as_bytes()),
            "and the stream's own headers: {given:?}"
        );
        assert!(
            !given.iter().any(|(k, _)| k == "authorization"),
            "the caller's credential is not handed on: {given:?}"
        );
    }
    assert_eq!(stream.finish().await, 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_mcp_header_on_the_stream_after_check_stripped_it_is_refused_before_the_engine() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers_with_mcp(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    // Envoy did not apply the strip, or something wrote the header again
    // after Check answered.
    stream
        .send(&request_headers_with(
            &tag,
            "/mcp",
            &[("mcp-session-id", "written-after-check")],
        ))
        .await;
    let _continue = stream.next().await.unwrap();
    stream.send(&request_body(CALLER_BODY)).await;
    let (status, body) = immediate_status(&stream.next().await.expect("an immediate response"));
    assert_eq!(status, 403);
    assert!(
        body.windows(14).any(|w| w == b"\"policy_error\""),
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(stream.finish().await, 0);
    {
        let seen = harness.gateway.seen();
        assert!(
            seen.request_headers.is_empty(),
            "the ports never saw the request"
        );
        assert_eq!(seen.exchanges, 0, "no credential was minted");
        assert_eq!(seen.settled.len(), 1, "the reservation came back");
    }
    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert!(
        sorted.intents.is_empty() && sorted.outcomes.is_empty(),
        "nothing was written to the WAL"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_mcp_headers_the_ports_name_are_set_on_the_forwarded_request() {
    let harness = Harness::start(Script {
        upstream_headers: vec![
            ("mcp-protocol-version".to_owned(), "2025-11-25".to_owned()),
            ("mcp-session-id".to_owned(), "session-0001".to_owned()),
        ],
        ..Script::default()
    })
    .await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers_with_mcp(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let _continue = stream.next().await.unwrap();
    stream.send(&request_body(CALLER_BODY)).await;
    let mutation = forwarded_mutation(&stream.next().await.expect("a body response"));
    let set: Vec<(String, Vec<u8>)> = mutation
        .set_headers
        .iter()
        .map(|o| {
            let h = o.header.as_ref().unwrap();
            (h.key.clone(), h.bytes().to_vec())
        })
        .collect();
    for (name, value) in [
        ("mcp-protocol-version", "2025-11-25"),
        ("mcp-session-id", "session-0001"),
    ] {
        assert!(
            set.contains(&(name.to_owned(), value.as_bytes().to_vec())),
            "the backend receives {name}: {set:?}"
        );
        assert!(
            !mutation.remove_headers.iter().any(|h| h == name),
            "and the same reply does not remove it: {:?}",
            mutation.remove_headers
        );
    }
    assert!(
        set.contains(&(
            "authorization".to_owned(),
            b"Bearer short-lived-backend-jwt-001".to_vec()
        )),
        "the exchanged credential is still the one set: {set:?}"
    );
    assert_eq!(stream.finish().await, 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ports_that_name_the_credential_header_stop_the_call_unsent() {
    let harness = Harness::start(Script {
        upstream_headers: vec![(
            "authorization".to_owned(),
            "Bearer chosen-by-the-ports".to_owned(),
        )],
        ..Script::default()
    })
    .await;
    let mut envoy = harness.envoy().await;
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers_with_mcp(),
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    let _continue = stream.next().await.unwrap();
    stream.send(&request_body(CALLER_BODY)).await;
    let (status, body) = immediate_status(&stream.next().await.expect("an immediate response"));
    assert_eq!(status, 403);
    assert!(
        body.windows(14).any(|w| w == b"\"policy_error\""),
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert!(
        !body.windows(9).any(|w| w == b"chosen-by"),
        "the value is not echoed"
    );
    assert_eq!(stream.finish().await, 0);
    {
        let seen = harness.gateway.seen();
        assert_eq!(seen.records.len(), 1, "the intent was closed");
        assert_eq!(seen.settled.len(), 1, "the reservation came back");
    }
    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::NotSent);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_with_its_headers_as_a_map_is_refused() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    // A repeated MCP header reaches the map form as one joined value.
    let mut headers = caller_headers_with_mcp();
    headers.push(("mcp-session-id", "session-0002"));
    let check = envoy
        .check(&check_request_as_map(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &headers,
        ))
        .await;
    assert_eq!(denied_status(&check.message.unwrap()), 403);
    assert_eq!(harness.server.waiting(), 0);
    assert!(harness.gateway.seen().settled.is_empty());
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_callers_x_envoy_header_is_removed_at_check_and_not_named_again_on_the_stream() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let mut headers = caller_headers();
    headers.push(("x-envoy-retry-on", "5xx"));
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &headers,
        ))
        .await;
    let response = check.message.expect("a CheckResponse");
    let Some(HttpResponse::OkResponse(ok)) = &response.http_response else {
        panic!("not allowed: {response:?}");
    };
    // Envoy's authorizer removes what `Check` names, `x-envoy` names
    // included.
    assert!(
        ok.headers_to_remove.iter().any(|h| h == "x-envoy-retry-on"),
        "{:?}",
        ok.headers_to_remove
    );
    let tag = tag_of(&response);
    let mut stream = envoy.process().await;
    // The stream has none: the authorizer removed it.
    stream.send(&request_headers(&tag, "/mcp")).await;
    let _continue = stream.next().await.unwrap();
    stream.send(&request_body(CALLER_BODY)).await;
    let mutation = forwarded_mutation(&stream.next().await.expect("a body response"));
    // Envoy keeps `x-envoy` names from a processor. Named again here,
    // under the audited `disallow_is_error`, Envoy would fail the call
    // with its bare 503 and close the stream.
    assert!(
        !mutation
            .remove_headers
            .iter()
            .any(|h| h == "x-envoy-retry-on"),
        "{:?}",
        mutation.remove_headers
    );
    assert!(
        mutation
            .remove_headers
            .iter()
            .any(|h| h == "x-forwarded-for"),
        "the other removals stand: {:?}",
        mutation.remove_headers
    );
    assert_eq!(stream.finish().await, 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_x_envoy_header_still_on_the_stream_after_check_named_it_is_refused_before_the_engine() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let mut headers = caller_headers();
    headers.push(("x-envoy-retry-on", "5xx"));
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &headers,
        ))
        .await;
    let tag = tag_of(&check.message.unwrap());
    let mut stream = envoy.process().await;
    // Envoy's authorizer did not remove it, or something wrote it again
    // after Check answered. The processor cannot remove it: Envoy keeps
    // `x-envoy` names from one. Forwarded, it would cross to the backend.
    stream
        .send(&request_headers_with(
            &tag,
            "/mcp",
            &[("x-envoy-retry-on", "5xx")],
        ))
        .await;
    let _continue = stream.next().await.unwrap();
    stream.send(&request_body(CALLER_BODY)).await;
    let (status, body) = immediate_status(&stream.next().await.expect("an immediate response"));
    assert_eq!(status, 403);
    assert!(
        body.windows(14).any(|w| w == b"\"policy_error\""),
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(stream.finish().await, 0);
    {
        let seen = harness.gateway.seen();
        assert!(
            seen.request_headers.is_empty(),
            "the ports never saw the request"
        );
        assert_eq!(seen.exchanges, 0, "no credential was minted");
        assert_eq!(seen.settled.len(), 1, "the reservation came back");
    }
    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert!(sorted.intents.is_empty(), "no intent was recorded");
    harness.stop().await;
}

/// A credential whose bytes are not UTF-8. With `encode_raw_headers` Envoy
/// carries them as the caller sent them (the map form would have rewritten
/// them before `Check` saw anything); the server reads a credential it
/// cannot check and refuses `401` as a decision, not a stream error, with
/// nothing left waiting. The reason (`invalid_token`) is the server's and
/// its log's: a `Check` has no request id, so the MCP reply is the status
/// and headers alone, as it is for every denial at `Check`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_that_is_not_utf_8_is_refused_at_check_and_leaves_nothing_waiting() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let mut headers: Vec<(&str, &[u8])> = caller_headers()
        .into_iter()
        .filter(|(k, _)| *k != "authorization")
        .map(|(k, v)| (k, v.as_bytes()))
        .collect();
    // Latin-1 `café`.
    headers.push(("authorization", b"Bearer caf\xe9".as_slice()));
    let check = envoy
        .check(&check_request_bytes(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &headers,
        ))
        .await;
    assert_eq!(check.status, 0, "a decision, not a stream error");
    let response = check.message.unwrap();
    assert_eq!(
        response.status.as_ref().map(|s| s.code),
        Some(rpc_code::PERMISSION_DENIED)
    );
    assert_eq!(denied_status(&response), 401);
    assert!(
        denied_body(&response).is_empty(),
        "no request id, so no JSON-RPC body: {}",
        denied_body(&response)
    );
    assert_eq!(harness.server.waiting(), 0);
    assert!(harness.gateway.seen().settled.is_empty());
    harness.stop().await;
}

/// A value that is not UTF-8 in a header the server does not read: `Check`
/// and the stream carry it as bytes, the ports see it as the caller sent
/// it, and the call goes through as any other. The server decodes no header
/// value it does not need, so Envoy never gets a stream error for one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_header_value_that_is_not_utf_8_crosses_as_bytes_and_errors_no_stream() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let note: &[u8] = b"caf\xe9";
    let mut headers: Vec<(&str, &[u8])> = caller_headers()
        .into_iter()
        .map(|(k, v)| (k, v.as_bytes()))
        .collect();
    headers.push(("x-caller-note", note));
    let check = envoy
        .check(&check_request_bytes(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &headers,
        ))
        .await;
    let response = check.message.expect("a CheckResponse");
    assert!(allowed(&response), "{response:?}");
    let tag = tag_of(&response);

    let mut stream = envoy.process().await;
    stream
        .send(&request_headers_with_bytes(
            &tag,
            "/mcp",
            &[("x-caller-note", note)],
        ))
        .await;
    let reply = stream.next().await.expect("a headers response");
    assert!(
        matches!(reply.response, Some(EnvoyResponse::RequestHeaders(_))),
        "{reply:?}"
    );
    stream.send(&request_body(CALLER_BODY)).await;
    let reply = stream.next().await.expect("a body response");
    let Some(EnvoyResponse::RequestBody(b)) = reply.response else {
        panic!("{reply:?}");
    };
    assert_eq!(
        b.response.unwrap().status,
        response_status::CONTINUE_AND_REPLACE
    );
    stream.send(&response_headers("200")).await;
    stream.next().await.expect("a response headers response");
    stream.send(&response_body(BACKEND_BODY)).await;
    stream.next().await.expect("a response body response");
    assert_eq!(stream.finish().await, 0);

    {
        let seen = harness.gateway.seen();
        assert_eq!(seen.request_headers.len(), 1);
        assert!(
            seen.request_headers[0].contains(&("x-caller-note".to_owned(), note.to_vec())),
            "the ports saw the bytes as sent: {:?}",
            seen.request_headers[0]
        );
        assert_eq!(seen.exchanges, 1);
        assert_eq!(seen.records.len(), 1);
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_outcome_append_marks_both_release_and_withhold_replies() {
    for (withhold_response, missing_commit_evidence, fail_notification) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, true, true),
        (false, false, true),
    ] {
        let harness = Harness::start(Script {
            withhold_response,
            missing_commit_evidence,
            fail_notification,
            ..Script::default()
        })
        .await;
        let mut envoy = harness.envoy().await;
        let check = envoy
            .check(&check_request(
                Some(harness.caller_certificate()),
                Some(ROUTE),
                &caller_headers(),
            ))
            .await;
        let tag = tag_of(&check.message.unwrap());
        let mut stream = envoy.process().await;
        stream.send(&request_headers(&tag, "/mcp")).await;
        let _continue = stream.next().await.unwrap();
        stream.send(&request_body(CALLER_BODY)).await;
        let forward = stream.next().await.unwrap();
        assert!(matches!(
            forward.response,
            Some(EnvoyResponse::RequestBody(_))
        ));
        harness.gateway.replicas.set_all(common::Mode::Refuse);
        stream.send(&response_headers("200")).await;
        let Some(EnvoyResponse::ResponseHeaders(response)) = stream.next().await.unwrap().response
        else {
            panic!("expected response headers");
        };
        let strip = response.response.unwrap().header_mutation.unwrap();
        assert!(
            strip
                .remove_headers
                .iter()
                .any(|k| k == "x-tatarus-operation")
        );
        assert!(
            strip
                .remove_headers
                .iter()
                .any(|k| k == "x-tatarus-outcome-record")
        );
        stream.send(&response_body(BACKEND_BODY)).await;
        let reply = stream.next().await.unwrap();
        let mutation = match reply.response {
            Some(EnvoyResponse::ResponseBody(body))
                if !withhold_response && !missing_commit_evidence && !fail_notification =>
            {
                let common = body.response.unwrap();
                assert_eq!(
                    common.body_mutation.unwrap().mutation.unwrap(),
                    tatarus_extproc_server::proto::Mutation::Body(BACKEND_BODY.to_vec())
                );
                common.header_mutation.unwrap()
            }
            Some(EnvoyResponse::ImmediateResponse(r))
                if withhold_response || missing_commit_evidence || fail_notification =>
            {
                assert_ne!(r.status.unwrap().code, 200);
                r.headers.unwrap()
            }
            other => panic!("unexpected Gate 8 reply: {other:?}"),
        };
        let set = mutation
            .set_headers
            .iter()
            .filter_map(|item| item.header.as_ref())
            .map(|header| (header.key.as_str(), header.bytes()))
            .collect::<Vec<_>>();
        assert!(set.contains(&("x-tatarus-outcome-record", b"unrecorded".as_slice())));
        {
            let seen = harness.gateway.seen();
            let [OutcomeRecord::Unrecorded(pending)] = seen.records.as_slice() else {
                panic!("expected one unrecorded outcome");
            };
            let operation = pending.operation().to_string();
            assert!(set.contains(&("x-tatarus-operation", operation.as_bytes())));
            assert_eq!(seen.exchanges, 1);
        }
        assert_eq!(stream.finish().await, 0);
        harness.stop().await;
    }
}
