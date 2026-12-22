//! The server held to the contract of Envoy's `ext_proc` filter.
//!
//! The filter sends each part of a request and of its response as one
//! message on a gRPC stream. gRPC bounds each message, not each DATA frame
//! of the HTTP/2 stream that carries them: a peer may put two messages in
//! one frame.
//!
//! A BUFFERED body is one message. Its `end_of_stream` is false when
//! trailers follow it, and Envoy sends nothing more until that message is
//! answered.
//!
//! Every message gets exactly one reply, of its own kind: a headers message
//! with no body after it is answered with a headers reply, which may still
//! replace the body (`CONTINUE_AND_REPLACE`).
//!
//! A governed route sends trailers both ways (`tatarus-envoy` requires
//! `SEND`), and what crosses Envoy in them is the server's to decide. A
//! request trailer is not covered by the header removal rules, and a
//! response trailer would reach the caller without Gate 8: every trailer is
//! removed. A request with trailers and no body has had none of the call's
//! header mutations and is refused. A response with trailers and no body is
//! ruled on by Gate 8 when its trailers come; a trailers reply cannot carry
//! a body, so a body Gate 8 releases there is withheld.
//!
//! Envoy keeps `host`, `:`-names and `x-envoy` names from a processor, and
//! under the audited `disallow_is_error` it does not skip such a removal
//! but fails the whole call on it, with its bare `status_on_error`. The
//! server never names one: a request trailer Envoy keeps refuses the call,
//! recorded unsent, since Envoy holds a BUFFERED request until its trailers
//! are answered; a response trailer Envoy keeps withholds the response,
//! before the record when the trailers end the response, after it when a
//! body came first.
//!
//! The server replaces a body with one `body` mutation, which Envoy applies
//! only to a BUFFERED body. A full-duplex streamed body passes the
//! conformance audit when the server holds it (`MODE-081`), but its replies
//! are `streamed_response` mutations this server does not write: such a
//! stream is refused before the Engine.
//!
//! A sent call's outcome is recorded however its stream ends, including
//! when the stream's lifetime runs out while the record is being written.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use bytes::Bytes;
use common::Mode;
use common::envoy::{
    BACKEND_BODY, CALLER_BODY, CANONICAL_BODY, Client, Harness, ROUTE, Script, caller_headers,
    check_request, eventually, request_body, request_body_with, request_headers, request_trailers,
    response_body, response_body_with, response_headers, response_headers_with, response_trailers,
    tag_of,
};
use tatarus_core::Outcome;
use tatarus_dispatch_record::OutcomeRecord;
use tatarus_envoy::config::ExtProcBodyMode;
use tatarus_extproc_server::grpc::frame;
use tatarus_extproc_server::proto::{
    Mutation, ProcessingResponse, ProtocolConfiguration, Request as EnvoyRequest,
    Response as EnvoyResponse, TrailersResponse, body_send_mode, response_status,
};
use tatarus_extproc_server::{Code, GrpcLimits, RouteSettings};

/// Gates 1 to 3 for one call; the tag its stream presents.
async fn admit(harness: &Harness, envoy: &mut Client) -> String {
    let check = envoy
        .check(&check_request(
            Some(harness.caller_certificate()),
            Some(ROUTE),
            &caller_headers(),
        ))
        .await;
    tag_of(&check.message.expect("a CheckResponse"))
}

/// The reply that lets request headers through unchanged.
fn request_continued(reply: ProcessingResponse) {
    let Some(EnvoyResponse::RequestHeaders(headers)) = reply.response else {
        panic!("not a request headers reply: {reply:?}");
    };
    assert_eq!(headers.response.unwrap().status, response_status::CONTINUE);
}

/// The reply that lets response headers through unchanged.
fn response_continued(reply: ProcessingResponse) {
    let Some(EnvoyResponse::ResponseHeaders(headers)) = reply.response else {
        panic!("not a response headers reply: {reply:?}");
    };
    assert_eq!(headers.response.unwrap().status, response_status::CONTINUE);
}

/// The request body reply that forwards the Engine's payload.
fn forwarded(reply: ProcessingResponse) {
    let Some(EnvoyResponse::RequestBody(body)) = reply.response else {
        panic!("not a request body reply: {reply:?}");
    };
    let common = body.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    assert_eq!(
        common.body_mutation.unwrap().mutation.unwrap(),
        Mutation::Body(CANONICAL_BODY.to_vec())
    );
}

/// The response body reply that releases `body`.
fn released(reply: ProcessingResponse, body: &[u8]) {
    let Some(EnvoyResponse::ResponseBody(reply)) = reply.response else {
        panic!("not a response body reply: {reply:?}");
    };
    let common = reply.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    assert_eq!(
        common.body_mutation.unwrap().mutation.unwrap(),
        Mutation::Body(body.to_vec())
    );
}

/// The HTTP status of an immediate response.
fn immediate_status(reply: &ProcessingResponse) -> i32 {
    match &reply.response {
        Some(EnvoyResponse::ImmediateResponse(immediate)) => immediate.status.map_or(0, |s| s.code),
        other => panic!("not an immediate response: {other:?}"),
    }
}

fn removed(trailers: TrailersResponse) -> BTreeSet<String> {
    trailers
        .header_mutation
        .map(|m| m.remove_headers.into_iter().collect())
        .unwrap_or_default()
}

/// The names a request trailers reply removes.
fn request_trailers_removed(reply: ProcessingResponse) -> BTreeSet<String> {
    let Some(EnvoyResponse::RequestTrailers(trailers)) = reply.response else {
        panic!("not a request trailers reply: {reply:?}");
    };
    removed(trailers)
}

/// The names a response trailers reply removes.
fn response_trailers_removed(reply: ProcessingResponse) -> BTreeSet<String> {
    let Some(EnvoyResponse::ResponseTrailers(trailers)) = reply.response else {
        panic!("not a response trailers reply: {reply:?}");
    };
    removed(trailers)
}

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// Runs an admitted call's request to its forward.
async fn forward(envoy: &mut Client, tag: &str) -> common::envoy::Stream {
    let mut stream = envoy.process().await;
    stream.send(&request_headers(tag, "/mcp")).await;
    request_continued(stream.next().await.expect("a headers reply"));
    stream.send(&request_body(CALLER_BODY)).await;
    forwarded(stream.next().await.expect("a body reply"));
    stream
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_buffered_request_body_with_trailers_after_it_is_answered_at_once() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;

    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    request_continued(stream.next().await.unwrap());
    stream.send(&request_body_with(CALLER_BODY, false)).await;
    forwarded(stream.next().await.expect("the body is answered at once"));
    assert_eq!(harness.gateway.seen().bodies, vec![CALLER_BODY.to_vec()]);

    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    stream.send(&response_body(BACKEND_BODY)).await;
    released(stream.next().await.unwrap(), BACKEND_BODY);
    assert_eq!(stream.finish().await, 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_buffered_response_body_with_trailers_after_it_is_ruled_on_at_once() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;
    let mut stream = forward(&mut envoy, &tag).await;

    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    stream.send(&response_body_with(BACKEND_BODY, false)).await;
    released(
        stream.next().await.expect("the body is ruled on at once"),
        BACKEND_BODY,
    );
    assert_eq!(stream.finish().await, 0);

    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_with_no_body_after_it_is_answered_in_its_own_kind() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;

    let mut stream = envoy.process().await;
    let mut headers = request_headers(&tag, "/mcp");
    if let Some(EnvoyRequest::RequestHeaders(h)) = &mut headers.request {
        h.end_of_stream = true;
    }
    stream.send(&headers).await;
    let reply = stream.next().await.unwrap();
    let Some(EnvoyResponse::RequestHeaders(h)) = reply.response else {
        panic!("a headers message is answered with a headers reply: {reply:?}");
    };
    let common = h.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    assert!(
        common
            .header_mutation
            .unwrap()
            .set_headers
            .iter()
            .any(|o| o.header.as_ref().is_some_and(|h| h.key == "authorization")),
        "the credential goes on the request"
    );
    assert_eq!(
        common.body_mutation.unwrap().mutation.unwrap(),
        Mutation::Body(CANONICAL_BODY.to_vec()),
        "the Engine's payload is the body"
    );

    // A 204: headers with no body after them.
    stream.send(&response_headers_with("204", true)).await;
    let reply = stream.next().await.unwrap();
    let Some(EnvoyResponse::ResponseHeaders(h)) = reply.response else {
        panic!("a headers message is answered with a headers reply: {reply:?}");
    };
    assert_eq!(h.response.unwrap().status, response_status::CONTINUE);
    assert_eq!(stream.finish().await, 0);
    {
        let seen = harness.gateway.seen();
        assert_eq!(seen.responses.len(), 1, "Gate 8 ruled on the response");
        assert_eq!(seen.records.len(), 1);
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_trailers_after_the_forward_are_removed() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;

    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    request_continued(stream.next().await.unwrap());
    stream.send(&request_body_with(CALLER_BODY, false)).await;
    forwarded(stream.next().await.unwrap());
    // A credential, the call's own mark and anything else in a trailer
    // would cross Envoy to the backend: all are removed.
    stream
        .send(&request_trailers(&[
            ("authorization", "Bearer smuggled"),
            ("x-tatarus-call", "0123"),
            ("X-Other", "1"),
        ]))
        .await;
    assert_eq!(
        request_trailers_removed(stream.next().await.unwrap()),
        names(&["authorization", "x-other", "x-tatarus-call"])
    );

    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    stream.send(&response_body(BACKEND_BODY)).await;
    released(stream.next().await.unwrap(), BACKEND_BODY);
    assert_eq!(stream.finish().await, 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_trailers_with_no_body_before_them_refuse_the_call() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;

    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    request_continued(stream.next().await.unwrap());
    // Envoy holds the headers for the body, which never comes; answered
    // with nothing to remove, the request would go upstream with none of
    // the call's mutations and the caller's own headers.
    stream
        .send(&request_trailers(&[("authorization", "Bearer caller")]))
        .await;
    assert_eq!(immediate_status(&stream.next().await.unwrap()), 400);
    assert_eq!(stream.finish().await, 0);

    assert!(eventually(|| harness.gateway.seen().settled.len() == 1).await);
    {
        let seen = harness.gateway.seen();
        assert!(seen.bodies.is_empty(), "the Engine never saw a call");
        assert_eq!(seen.exchanges, 0);
        assert!(seen.records.is_empty());
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_trailers_after_the_ruling_are_removed() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;
    let mut stream = forward(&mut envoy, &tag).await;

    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    stream.send(&response_body_with(BACKEND_BODY, false)).await;
    released(stream.next().await.unwrap(), BACKEND_BODY);
    stream
        .send(&response_trailers(&[
            ("x-backend-detail", "internal"),
            ("grpc-status", "0"),
        ]))
        .await;
    assert_eq!(
        response_trailers_removed(stream.next().await.unwrap()),
        names(&["grpc-status", "x-backend-detail"])
    );
    assert_eq!(stream.finish().await, 0);

    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    assert!(!sorted.outcomes[0].statement().response_withheld);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_trailers_with_no_body_before_them_do_not_skip_gate_8() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;
    let mut stream = forward(&mut envoy, &tag).await;

    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    stream
        .send(&response_trailers(&[("x-backend-detail", "internal")]))
        .await;
    assert_eq!(
        response_trailers_removed(stream.next().await.unwrap()),
        names(&["x-backend-detail"])
    );
    assert_eq!(stream.finish().await, 0);
    {
        let seen = harness.gateway.seen();
        assert_eq!(seen.responses.len(), 1, "Gate 8 ruled on the response");
        assert_eq!(seen.records.len(), 1);
        assert!(matches!(seen.records[0], OutcomeRecord::Durable(_)));
        assert_eq!(seen.delivered.len(), 1, "the empty response was released");
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_released_in_reply_to_trailers_is_withheld_and_recorded_so() {
    let harness = Harness::start(Script {
        release_body: Some(br#"{"jsonrpc":"2.0","id":1,"result":{}}"#.to_vec()),
        ..Script::default()
    })
    .await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;
    let mut stream = forward(&mut envoy, &tag).await;

    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    stream.send(&response_trailers(&[("x-a", "1")])).await;
    assert_eq!(immediate_status(&stream.next().await.unwrap()), 403);
    assert_eq!(stream.finish().await, 0);

    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1, "the sent call is recorded");
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    assert!(sorted.outcomes[0].statement().response_withheld);
    assert!(
        harness.gateway.seen().delivered.is_empty(),
        "a withheld response is not delivered"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_duplex_streamed_body_is_refused_before_the_engine() {
    let held = ExtProcBodyMode::FullDuplexStreamed {
        server_holds_body_until_checked: true,
    };
    let mut route = RouteSettings::conformant(Duration::from_millis(1_600));
    route.configured.processing_mode.request_body_mode = held;
    route.configured.processing_mode.response_body_mode = held;
    let harness = Harness::start(Script {
        route_settings: Some(route),
        ..Script::default()
    })
    .await;
    let mut envoy = harness.envoy().await;

    // Whether Envoy reports the mode on the stream or only the route's
    // configuration says it, the stream is refused, at its request headers:
    // no `CONTINUE` is given for a body this server cannot serve.
    let reported = ProtocolConfiguration {
        request_body_mode: body_send_mode::FULL_DUPLEX_STREAMED,
        response_body_mode: body_send_mode::FULL_DUPLEX_STREAMED,
        send_body_without_waiting_for_header_response: false,
    };
    for (calls, protocol) in [(1, Some(reported)), (2, None)] {
        let tag = admit(&harness, &mut envoy).await;
        let mut stream = envoy.process().await;
        let mut headers = request_headers(&tag, "/mcp");
        headers.protocol_config = protocol;
        stream.send(&headers).await;
        assert_eq!(immediate_status(&stream.next().await.unwrap()), 403);
        assert_eq!(stream.finish().await, 0);
        assert!(eventually(|| harness.gateway.seen().settled.len() == calls).await);
    }
    {
        let seen = harness.gateway.seen();
        assert!(seen.bodies.is_empty(), "the ports never saw a body");
        assert_eq!(seen.exchanges, 0);
        assert!(seen.records.is_empty());
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_outcome_whose_record_outlives_the_stream_still_reaches_the_gateway() {
    // Give the append a longer deadline than the entire stream. Sending the
    // response immediately leaves the full stream budget for the HTTP/2 work.
    let script = Script {
        wal_deadline: Some(Duration::from_secs(3)),
        ..Script::default()
    };
    let harness = Harness::start_with(script, |mut settings| {
        settings.stream_lifetime = Duration::from_millis(1_500);
        settings
    })
    .await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;
    let opened = tokio::time::Instant::now();
    let mut stream = forward(&mut envoy, &tag).await;
    assert!(
        opened.elapsed() < Duration::from_millis(1_000),
        "precondition: the request side ended early in the stream's lifetime"
    );

    // The intent already reached quorum. Hold the outcome until the WAL
    // deadline and verify that the backend response was processed first.
    harness.gateway.replicas.set_all(Mode::Silent);
    let before = harness.gateway.replicas.appends_attempted();
    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    stream.send(&response_body(BACKEND_BODY)).await;
    assert!(
        eventually(|| {
            harness.gateway.seen().responses.len() == 1
                && harness.gateway.replicas.appends_attempted() > before
        })
        .await,
        "the gateway began recording an answered call"
    );
    assert_eq!(
        stream.finish().await,
        i32::from(Code::DEADLINE_EXCEEDED.value())
    );
    assert!(
        harness.gateway.seen().records.is_empty(),
        "the outcome must still be pending at stream expiry"
    );

    assert!(
        eventually(|| harness.gateway.seen().records.len() == 1).await,
        "the outcome reached the gateway after the stream ended"
    );
    assert!(matches!(
        harness.gateway.seen().records[0],
        OutcomeRecord::Unrecorded(_)
    ));
    // An outcome that is not durable does not keep the backend's answer
    // from the caller, so the call was released: its reservation reaches
    // the gateway's `delivered` hook from the record's task, with the
    // stream gone.
    assert!(
        eventually(|| harness.gateway.seen().delivered.len() == 1).await,
        "the released call's reservation reached the gateway after the stream ended"
    );
    {
        let seen = harness.gateway.seen();
        let OutcomeRecord::Unrecorded(pending) = &seen.records[0] else {
            panic!("{:?}", seen.records);
        };
        assert_eq!(&seen.delivered[0].0, pending.operation());
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_body_message_ends_the_stream_and_the_call_is_recorded_unanswered() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;
    let mut stream = forward(&mut envoy, &tag).await;

    // BUFFERED sends one body message. The first was forwarded as the
    // whole body; a second is not Envoy's protocol, and the backend may
    // already have acted on the first.
    stream.send(&request_body(b"more")).await;
    assert_eq!(immediate_status(&stream.next().await.unwrap()), 403);
    assert_eq!(stream.finish().await, 0);
    assert!(eventually(|| harness.gateway.seen().records.len() == 1).await);
    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Unknown);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_messages_in_one_data_frame_are_read_one_by_one() {
    let limit = 8 * 1024;
    let harness = Harness::start_with(Script::default(), |mut settings| {
        settings.grpc = GrpcLimits {
            max_message_bytes: limit,
        };
        settings
    })
    .await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;

    let mut stream = envoy.process().await;
    let headers = frame(&request_headers(&tag, "/mcp"));
    let body = frame(&request_body(&vec![b'x'; limit - 64]));
    assert!(body.len() <= limit + 5, "each message is within the limit");
    let mut both = headers.to_vec();
    both.extend_from_slice(&body);
    assert!(both.len() > limit + 5, "the two together are not");
    stream.send_raw(Bytes::from(both)).await;
    request_continued(stream.next().await.expect("the headers are read"));
    forwarded(stream.next().await.expect("the body is read"));
    assert_eq!(stream.finish().await, 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_trailer_envoy_keeps_is_refused_and_the_call_recorded_unsent() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;

    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    request_continued(stream.next().await.unwrap());
    stream.send(&request_body_with(CALLER_BODY, false)).await;
    forwarded(stream.next().await.unwrap());
    // Envoy keeps `x-envoy` names from a processor. Named for removal
    // under the audited `disallow_is_error`, Envoy would fail the call
    // itself, with its bare `status_on_error` and the stream closed. The
    // server refuses the call first, with the caller's own reply. Envoy
    // holds a BUFFERED request until its trailers are answered, so nothing
    // has gone upstream: the call is recorded unsent.
    stream
        .send(&request_trailers(&[
            ("x-envoy-attempt-count", "1"),
            ("authorization", "Bearer smuggled"),
        ]))
        .await;
    assert_eq!(immediate_status(&stream.next().await.unwrap()), 400);
    assert_eq!(stream.finish().await, 0);

    assert!(eventually(|| harness.gateway.seen().settled.len() == 1).await);
    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1, "the sent call is recorded");
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::NotSent);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_trailer_envoy_keeps_withholds_a_body_less_response_recorded_so() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;
    let mut stream = forward(&mut envoy, &tag).await;

    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    // `host` is never a processor's to remove. Gate 8 rules with the
    // trailers in hand, so the response is withheld before the record.
    stream
        .send(&response_trailers(&[("host", "backend.internal")]))
        .await;
    assert_eq!(immediate_status(&stream.next().await.unwrap()), 403);
    assert_eq!(stream.finish().await, 0);

    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    assert!(sorted.outcomes[0].statement().response_withheld);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_trailer_envoy_keeps_after_the_release_withholds_the_response() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;
    let mut stream = forward(&mut envoy, &tag).await;

    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    stream.send(&response_body_with(BACKEND_BODY, false)).await;
    released(stream.next().await.unwrap(), BACKEND_BODY);
    // Envoy holds the released body for the trailers' reply. Naming this
    // trailer for removal would have Envoy fail the call with its bare
    // 503; the server withholds the response itself, with the caller's
    // reply.
    stream
        .send(&response_trailers(&[(
            "x-envoy-upstream-service-time",
            "3",
        )]))
        .await;
    assert_eq!(immediate_status(&stream.next().await.unwrap()), 403);
    assert_eq!(stream.finish().await, 0);

    // The record came with the body's reply, as it must come before a
    // release, and so before the trailers: it says released. The server's
    // log line is the trace of the withhold.
    let sorted = harness.gateway.replicas.sorted(&harness.gateway.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    assert!(!sorted.outcomes[0].statement().response_withheld);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_request_headers_frame_on_one_grpc_stream_is_rejected() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let first_tag = admit(&harness, &mut envoy).await;
    let second_tag = admit(&harness, &mut envoy).await;

    // Complete a full request + response cycle on one stream (`waiting` and `sent`
    // both become `None`), then try to reuse the same gRPC stream for a second
    // `RequestHeaders`: `self.started` must refuse it with an immediate 400 and
    // close the stream without touching the second admitted call's engine path.
    let mut stream = forward(&mut envoy, &first_tag).await;
    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    stream.send(&response_body(BACKEND_BODY)).await;
    released(stream.next().await.unwrap(), BACKEND_BODY);

    stream.send(&request_headers(&second_tag, "/mcp")).await;
    assert_eq!(immediate_status(&stream.next().await.unwrap()), 403);
    assert_eq!(stream.finish().await, 0);
    assert_eq!(
        harness.gateway.seen().bodies.len(),
        1,
        "the second call on the reused stream never reached the Engine"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate_8_response_body_replacement_removes_transfer_encoding() {
    let harness = Harness::start(Script::default()).await;
    let mut envoy = harness.envoy().await;
    let tag = admit(&harness, &mut envoy).await;
    let mut stream = forward(&mut envoy, &tag).await;

    stream.send(&response_headers("200")).await;
    response_continued(stream.next().await.unwrap());
    stream.send(&response_body(BACKEND_BODY)).await;
    let reply = stream.next().await.unwrap();
    let Some(EnvoyResponse::ResponseBody(resp)) = reply.response else {
        panic!("expected ResponseBody reply, got {reply:?}");
    };
    let common = resp.response.unwrap();
    let header_mutation = common
        .header_mutation
        .expect("response body replacement mutates framing headers");
    assert!(
        header_mutation
            .remove_headers
            .iter()
            .any(|h| h == "transfer-encoding"),
        "replace_body must strip transfer-encoding alongside setting content-length"
    );
    assert_eq!(stream.finish().await, 0);
    harness.stop().await;
}
