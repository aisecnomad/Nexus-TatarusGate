//! The gateway on a loopback mutual-TLS listener, driven by a gRPC client
//! that plays Envoy: `ext_authz` then `ext_proc`, byte for byte as Envoy's
//! filters send them.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::let_underscore_must_use
)]

mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use support::*;
use tatarus_core::{Outcome, Reason, Txn};
use tatarus_crypto::sha256;
use tatarus_gateway::{grpc, proto};

async fn harness() -> (Harness, Arc<Scripted>) {
    let scripted = Arc::new(Scripted::default());
    let harness = Harness::start(scripted_backends(&scripted), settings()).await;
    (harness, scripted)
}

/// `ext_authz` for the good token, returning the handle.
async fn authorized(harness: &Harness) -> String {
    let mut envoy = harness.envoy().await;
    let (status, response) = check(&mut envoy, &check_request(Some(GOOD_TOKEN), ROUTE)).await;
    assert_eq!(status, Some(0));
    let response = response.unwrap();
    assert_eq!(response.status.as_ref().map(|s| s.code), Some(0));
    handle_of(&response)
}

/// Opens `ext_proc` and sends the request headers for `body`.
async fn stream_with_headers(harness: &Harness, handle: &str, body: &[u8]) -> ProcStream {
    let mut envoy = harness.envoy().await;
    let mut stream = ProcStream::open(&mut envoy, None).await;
    stream
        .send(&request_headers(Some(handle), body.len()))
        .await;
    let reply = stream.recv().await.unwrap();
    assert!(
        matches!(
            reply.response,
            Some(proto::processing_response::Response::RequestHeaders(_))
        ),
        "headers continue: {reply:?}"
    );
    stream
}

fn json_body(immediate: &proto::ImmediateResponse) -> serde_json::Value {
    serde_json::from_slice(&immediate.body).unwrap()
}

fn immediate_header<'a>(immediate: &'a proto::ImmediateResponse, name: &str) -> Option<&'a [u8]> {
    immediate.headers.as_ref().and_then(|h| set_header(h, name))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowed_tools_call_forwards_the_bound_body_with_the_exchanged_credential() {
    let (harness, scripted) = harness().await;
    let mut envoy = harness.envoy().await;
    let (status, response) = check(&mut envoy, &check_request(Some(GOOD_TOKEN), ROUTE)).await;
    assert_eq!(status, Some(0));
    let response = response.unwrap();
    let Some(proto::check_response::HttpResponse::OkResponse(ok)) = &response.http_response else {
        panic!("ok response: {response:?}");
    };
    // The inbound token and spoofable forwarding headers never pass
    // `ext_authz`.
    assert!(ok.headers_to_remove.iter().any(|h| h == "authorization"));
    assert!(ok.headers_to_remove.iter().any(|h| h == "x-forwarded-for"));
    // The MCP headers stay for `ext_proc`, which needs them to read the
    // message, and strips them itself below.
    assert!(!ok.headers_to_remove.iter().any(|h| h.starts_with("mcp-")));
    let handle = handle_of(&response);

    let body = tools_call(25);
    let mut stream = stream_with_headers(&harness, &handle, &body).await;
    stream.send(&request_body(&body, true)).await;
    let reply = stream.recv().await.unwrap();
    let common = request_body_reply(&reply).expect("request body reply");
    assert_eq!(common.status, proto::COMMON_RESPONSE_CONTINUE);
    let Some(proto::body_mutation::Mutation::Body(forwarded)) = common
        .body_mutation
        .as_ref()
        .and_then(|m| m.mutation.as_ref())
    else {
        panic!("body mutation: {common:?}");
    };
    assert_eq!(forwarded.as_ref(), body.as_slice(), "forwarded unchanged");
    let mutation = common.header_mutation.as_ref().unwrap();
    assert_eq!(
        set_header(mutation, "authorization"),
        Some(format!("Bearer {EXCHANGED}").as_bytes())
    );
    assert_eq!(
        set_header(mutation, "content-length"),
        Some(body.len().to_string().as_bytes())
    );
    assert!(set_header(mutation, "x-tatarus-operation-id").is_some());
    assert!(
        mutation
            .remove_headers
            .iter()
            .any(|h| h == "x-forwarded-for")
    );
    assert!(
        mutation
            .remove_headers
            .iter()
            .any(|h| h == "transfer-encoding")
    );
    assert!(
        mutation
            .remove_headers
            .iter()
            .any(|h| h == "mcp-session-id")
    );
    // The dispatch intent was durable before the credential was minted,
    // and it names the digest of the forwarded bytes.
    {
        let intents = scripted.intents.lock().unwrap();
        assert_eq!(intents.len(), 1);
        assert_eq!(intents[0].1, sha256(&body));
    }
    assert_eq!(scripted.exchanges.load(Ordering::Relaxed), 1);

    stream.send(&response_headers("application/json")).await;
    let reply = stream.recv().await.unwrap();
    assert!(matches!(
        reply.response,
        Some(proto::processing_response::Response::ResponseHeaders(_))
    ));
    stream
        .send(&response_body(
            br#"{"jsonrpc":"2.0","id":7,"result":{"content":[]}}"#,
        ))
        .await;
    let reply = stream.recv().await.unwrap();
    assert!(matches!(
        reply.response,
        Some(proto::processing_response::Response::ResponseBody(_))
    ));
    stream.close_send();
    assert!(stream.recv().await.is_none());
    assert_eq!(stream.status, Some(0));
    let closed = scripted.closed.lock().unwrap().clone();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].1, Outcome::Committed);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_deny_is_a_403_with_the_jsonrpc_refusal() {
    let (harness, scripted) = harness().await;
    let handle = authorized(&harness).await;
    let body = tools_call(5_000);
    let mut stream = stream_with_headers(&harness, &handle, &body).await;
    stream.send(&request_body(&body, true)).await;
    let reply = stream.recv().await.unwrap();
    let immediate = immediate(&reply).expect("immediate response");
    assert_eq!(immediate.status.as_ref().map(|s| s.code), Some(403));
    assert_eq!(immediate.details, "policy_denied");
    let json = json_body(immediate);
    assert_eq!(json["jsonrpc"], "2.0");
    assert_eq!(json["id"], 7);
    assert_eq!(json["error"]["code"], -31080);
    assert_eq!(json["error"]["data"]["reason"], "policy_denied");
    assert!(immediate_header(immediate, "x-tatarus-trace-id").is_some());
    assert!(immediate_header(immediate, "retry-after").is_none());
    assert!(scripted.intents.lock().unwrap().is_empty());
    assert_eq!(scripted.exchanges.load(Ordering::Relaxed), 0);
    assert!(stream.recv().await.is_none());
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_unavailable_is_a_503_and_nothing_is_forwarded() {
    let (harness, scripted) = harness().await;
    scripted.wal_down.store(true, Ordering::Relaxed);
    let handle = authorized(&harness).await;
    let body = tools_call(25);
    let mut stream = stream_with_headers(&harness, &handle, &body).await;
    stream.send(&request_body(&body, true)).await;
    let reply = stream.recv().await.unwrap();
    let immediate = immediate(&reply).expect("immediate response");
    assert_eq!(immediate.status.as_ref().map(|s| s.code), Some(503));
    assert_eq!(immediate.details, "record_unavailable");
    assert!(immediate_header(immediate, "retry-after").is_some());
    assert_eq!(
        scripted.exchanges.load(Ordering::Relaxed),
        0,
        "no credential minted"
    );
    assert!(request_body_reply(&reply).is_none(), "no body released");
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_tree_is_denied_at_both_filters() {
    let (harness, scripted) = harness().await;
    // Revoked after ext_authz allowed: ext_proc reads the copy again.
    let handle = authorized(&harness).await;
    scripted
        .revoked
        .lock()
        .unwrap()
        .insert(Txn::parse(TXN).unwrap());
    let body = tools_call(25);
    let mut stream = stream_with_headers(&harness, &handle, &body).await;
    stream.send(&request_body(&body, true)).await;
    let reply = stream.recv().await.unwrap();
    let immediate = immediate(&reply).expect("immediate response");
    let revoked_status = i32::from(Reason::Revoked.http_status());
    assert_eq!(
        immediate.status.as_ref().map(|s| s.code),
        Some(revoked_status)
    );
    assert_eq!(immediate.details, "revoked");
    assert_eq!(scripted.decisions.load(Ordering::Relaxed), 0);

    // And ext_authz refuses it outright.
    let mut envoy = harness.envoy().await;
    let (status, response) = check(&mut envoy, &check_request(Some(GOOD_TOKEN), ROUTE)).await;
    assert_eq!(status, Some(0));
    let response = response.unwrap();
    assert_eq!(response.status.as_ref().map(|s| s.code), Some(7));
    let Some(proto::check_response::HttpResponse::DeniedResponse(denied)) = &response.http_response
    else {
        panic!("denied response: {response:?}");
    };
    assert_eq!(denied.status.as_ref().map(|s| s.code), Some(revoked_status));
    assert!(
        response.dynamic_metadata.is_none(),
        "no handle for a denied call"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_or_bad_token_is_a_401_challenge() {
    let (harness, _scripted) = harness().await;
    let mut envoy = harness.envoy().await;
    for token in [None, Some("forged.token.value")] {
        let (status, response) = check(&mut envoy, &check_request(token, ROUTE)).await;
        assert_eq!(status, Some(0));
        let response = response.unwrap();
        let Some(proto::check_response::HttpResponse::DeniedResponse(denied)) =
            &response.http_response
        else {
            panic!("denied response: {response:?}");
        };
        assert_eq!(denied.status.as_ref().map(|s| s.code), Some(401));
        assert!(
            denied
                .headers
                .iter()
                .filter_map(|o| o.header.as_ref())
                .any(|h| h.key == "www-authenticate" && h.value == "Bearer")
        );
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_changed_after_the_decision_is_refused() {
    let (harness, scripted) = harness().await;
    let handle = authorized(&harness).await;
    let body = tools_call(25);
    let mut stream = stream_with_headers(&harness, &handle, &body).await;
    stream.send(&request_body(&body, true)).await;
    let reply = stream.recv().await.unwrap();
    assert!(request_body_reply(&reply).is_some());
    // Envoy sends more request body after the decision: not what was bound.
    stream.send(&request_body(&tools_call(9_999), true)).await;
    let reply = stream.recv().await.unwrap();
    let immediate = immediate(&reply).expect("immediate response");
    assert_eq!(immediate.status.as_ref().map(|s| s.code), Some(400));
    assert_eq!(immediate.details, "header_body_mismatch");
    let closed = scripted.closed.lock().unwrap().clone();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].1, Outcome::Unknown);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chunked_or_mislabelled_body_is_refused_before_any_decision() {
    let (harness, scripted) = harness().await;
    // A body in two messages.
    let handle = authorized(&harness).await;
    let body = tools_call(25);
    let mut stream = stream_with_headers(&harness, &handle, &body).await;
    let (first, _) = body.split_at(10);
    stream.send(&request_body(first, false)).await;
    let reply = stream.recv().await.unwrap();
    assert_eq!(immediate(&reply).unwrap().details, "header_body_mismatch");
    // A content-length that does not match the body.
    let handle = authorized(&harness).await;
    let mut stream = stream_with_headers(&harness, &handle, &tools_call(250)).await;
    stream.send(&request_body(&body, true)).await;
    let reply = stream.recv().await.unwrap();
    assert_eq!(immediate(&reply).unwrap().details, "header_body_mismatch");
    assert_eq!(scripted.decisions.load(Ordering::Relaxed), 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handle_works_once_and_only_from_ext_authz() {
    let (harness, _scripted) = harness().await;
    let handle = authorized(&harness).await;
    let body = tools_call(25);
    let mut stream = stream_with_headers(&harness, &handle, &body).await;
    stream.send(&request_body(&body, true)).await;
    assert!(request_body_reply(&stream.recv().await.unwrap()).is_some());

    for handle in [
        Some(handle.as_str()),
        None,
        Some("00000000000000000000000000000000"),
    ] {
        let mut envoy = harness.envoy().await;
        let mut replay = ProcStream::open(&mut envoy, None).await;
        replay.send(&request_headers(handle, body.len())).await;
        let reply = replay.recv().await.unwrap();
        let immediate = immediate(&reply).expect("immediate response");
        assert_eq!(immediate.status.as_ref().map(|s| s.code), Some(401));
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_pinned_envoy_identity_is_served() {
    let (harness, _scripted) = harness().await;
    let impostor = spiffe("ns/finance/sa/billing-agent");
    let refused = match harness.connect_as(&impostor).await {
        Err(_) => true,
        Ok(mut sender) => {
            let (tx, body) = body_channel();
            drop(tx);
            let request = grpc_request(tatarus_gateway::CHECK_PATH, body, None);
            tokio::time::timeout(Duration::from_secs(5), sender.send_request(request))
                .await
                .map_or(true, |r| r.is_err())
        }
    };
    assert!(refused, "an identity other than Envoy's is not served");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        tatarus_gateway::ServeCounters::get(&harness.counters.refused_identity),
        1
    );
    // Envoy itself still is.
    let _ = authorized(&harness).await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_oversize_and_compressed_messages_are_refused() {
    let (harness, _scripted) = harness().await;
    let mut envoy = harness.envoy().await;
    let path = tatarus_gateway::CHECK_PATH;
    // A prefix announcing three bytes that are not a protobuf message.
    let (status, messages) = unary_raw(
        &mut envoy,
        path,
        vec![Bytes::from_static(&[0, 0, 0, 0, 3, 0xff, 0xff, 0xff])],
        None,
    )
    .await;
    assert_eq!(status, Some(3));
    assert!(messages.is_empty());
    // A truncated message.
    let (status, _) = unary_raw(
        &mut envoy,
        path,
        vec![Bytes::from_static(&[0, 0, 0, 0, 9, 1])],
        None,
    )
    .await;
    assert_eq!(status, Some(3));
    // Larger than the configured maximum.
    let (status, _) = unary_raw(
        &mut envoy,
        path,
        vec![Bytes::from_static(&[0, 0, 0x10, 0, 0])],
        None,
    )
    .await;
    assert_eq!(status, Some(8));
    // Compressed.
    let (status, _) = unary_raw(
        &mut envoy,
        path,
        vec![Bytes::from_static(&[1, 0, 0, 0, 0])],
        None,
    )
    .await;
    assert_eq!(status, Some(12));
    // Two messages on a unary call.
    let one = grpc::encode(&check_request(Some(GOOD_TOKEN), ROUTE)).unwrap();
    let (status, _) = unary_raw(&mut envoy, path, vec![one.clone(), one], None).await;
    assert_eq!(status, Some(3));
    // An unknown method.
    let (status, _) = unary_raw(&mut envoy, "/grpc.health.v1.Health/Check", vec![], None).await;
    assert_eq!(status, Some(12));
    // A malformed message on the ext_proc stream ends it with an error.
    let mut stream = ProcStream::open(&mut envoy, None).await;
    stream
        .send_raw(Bytes::from_static(&[0, 0, 0, 0, 2, 0x0a, 0xff]))
        .await;
    assert!(stream.recv().await.is_none());
    assert_eq!(stream.status, Some(3));
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missed_deadline_fails_closed() {
    let (harness, scripted) = harness().await;
    // ext_authz: the caller's grpc-timeout is shorter than the check.
    *scripted.verify_delay.lock().unwrap() = Duration::from_millis(300);
    let mut envoy = harness.envoy().await;
    let request = grpc::encode(&check_request(Some(GOOD_TOKEN), ROUTE)).unwrap();
    let (status, messages) = unary_raw(
        &mut envoy,
        tatarus_gateway::CHECK_PATH,
        vec![request],
        Some("50m"),
    )
    .await;
    assert_eq!(status, Some(4));
    assert!(messages.is_empty(), "no allow after the deadline");
    *scripted.verify_delay.lock().unwrap() = Duration::ZERO;

    // ext_proc: the Engine answers after the decision deadline.
    let handle = authorized(&harness).await;
    *scripted.engine_delay.lock().unwrap() = Duration::from_millis(900);
    let body = tools_call(25);
    let mut stream = stream_with_headers(&harness, &handle, &body).await;
    stream.send(&request_body(&body, true)).await;
    let reply = stream.recv().await.unwrap();
    let immediate = immediate(&reply).expect("immediate response");
    assert_eq!(immediate.status.as_ref().map(|s| s.code), Some(503));
    assert_eq!(immediate.details, "dependency_unavailable");
    // The late decision is ended as not sent once it arrives.
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let closed = scripted.closed.lock().unwrap().clone();
    assert_eq!(closed.len(), 1, "{closed:?}");
    assert_eq!(closed[0].1, Outcome::NotSent);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_stream_response_is_withheld() {
    let (harness, scripted) = harness().await;
    let handle = authorized(&harness).await;
    let body = tools_call(25);
    let mut stream = stream_with_headers(&harness, &handle, &body).await;
    stream.send(&request_body(&body, true)).await;
    assert!(request_body_reply(&stream.recv().await.unwrap()).is_some());
    stream.send(&response_headers("text/event-stream")).await;
    let reply = stream.recv().await.unwrap();
    let immediate = immediate(&reply).expect("immediate response");
    assert_eq!(immediate.details, "response_withheld");
    assert_eq!(scripted.closed.lock().unwrap().len(), 1);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn envoys_own_local_reply_passes_the_response_path_unchanged() {
    // Envoy runs ext_proc's response path on a reply an earlier filter
    // made (an ext_authz denial): the stream's first message is the
    // response headers. Nothing went upstream, so the reply passes as is.
    let (harness, scripted) = harness().await;
    let mut envoy = harness.envoy().await;
    let mut stream = ProcStream::open(&mut envoy, None).await;
    stream.send(&response_headers("application/json")).await;
    let reply = stream.recv().await.unwrap();
    assert!(
        matches!(
            reply.response,
            Some(proto::processing_response::Response::ResponseHeaders(_))
        ),
        "{reply:?}"
    );
    stream
        .send(&response_body(br#"{"jsonrpc":"2.0","id":null,"error":{}}"#))
        .await;
    let reply = stream.recv().await.unwrap();
    let Some(proto::processing_response::Response::ResponseBody(body)) = reply.response else {
        panic!("body continued: {reply:?}");
    };
    assert!(body.response.unwrap().body_mutation.is_none(), "unchanged");
    assert_eq!(
        scripted
            .decisions
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );

    // A request after the response is still out of order.
    stream.send(&request_headers(None, 10)).await;
    assert!(stream.recv().await.is_none());
    harness.stop().await;
}
