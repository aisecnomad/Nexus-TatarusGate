//! The Release 1a gateway end to end: Envoy's two filters played by a gRPC
//! client, and behind the processing server the real deployment adapter over
//! a signed Registry, a Token Service credential bound to the caller's
//! certificate, a revocation replica, the decision engine on a platform floor
//! and a team policy, a route rate limit, and signed WAL replicas. Only the
//! Token Service's wire client is a stub.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use common::deployment::{
    AGENT_POD, CONNECTOR_NAME, CONNECTOR_RESOURCE, OTHER_POD, PROTOCOL, READ_TOOL, ROUTE, SESSION,
    StubExchange, WRITE_TOOL, World, agent, backend_result, canonical_tools_call, mcp_headers, pod,
    tools_call,
};
use common::envoy::{
    Harness, check_request, eventually, request_body, request_headers, response_body,
    response_headers, tag_of,
};
use tatarus_canon::Value;
use tatarus_core::{Outcome, RouteId, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_extproc_server::deployment::{
    Deployment, InventoryUnavailable, ToolInventory, TrustState,
};
use tatarus_extproc_server::proto::{
    CheckResponse, HttpResponse, Mutation, ProcessingResponse, Response as EnvoyResponse,
    response_status,
};
use tatarus_registry::{AssuranceProfile, BackendEntry};
use tatarus_revocation_state::revocation::{Kind, Selector};

type Gateway = Arc<Deployment<StubExchange>>;

/// The world served: the harness owns the development CA that issued the
/// agent's certificate, so the forwarded certificate and the Envoy client
/// chain to the same root.
async fn serve(
    world: &mut World,
    rate: Option<u32>,
) -> (Harness<Deployment<StubExchange>>, Gateway) {
    let gateway = world.deployment(rate);
    let harness = Harness::start_gateway(
        gateway.clone(),
        world.take_ca(),
        world.clock.clone(),
        |settings| settings,
    )
    .await;
    (harness, gateway)
}

fn denied_status(response: &CheckResponse) -> i32 {
    match &response.http_response {
        Some(HttpResponse::DeniedResponse(denied)) => denied.status.map_or(0, |s| s.code),
        other => panic!("not denied: {other:?}"),
    }
}

fn immediate_status(response: &ProcessingResponse) -> (i32, Vec<u8>) {
    match &response.response {
        Some(EnvoyResponse::ImmediateResponse(immediate)) => (
            immediate.status.map_or(0, |s| s.code),
            immediate.body.clone(),
        ),
        other => panic!("not an immediate response: {other:?}"),
    }
}

fn request_headers_of(world: &World, token: &str) -> Vec<(String, String)> {
    let mut headers = World::check_headers(token);
    headers.extend(
        mcp_headers()
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned())),
    );
    let _world = world;
    headers
}

fn as_refs(headers: &[(String, String)]) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

/// Runs gates 1 to 3 for the agent with `token` and returns the tag of the
/// admitted call.
async fn admitted(
    envoy: &mut common::envoy::Client,
    world: &World,
    token: &str,
) -> (CheckResponse, String) {
    let headers = request_headers_of(world, token);
    admitted_with_headers(envoy, world, &as_refs(&headers)).await
}

async fn admitted_with_headers(
    envoy: &mut common::envoy::Client,
    world: &World,
    headers: &[(&str, &str)],
) -> (CheckResponse, String) {
    let check = envoy
        .check(&check_request(
            Some(world.agent_certificate.clone()),
            Some(ROUTE),
            headers,
        ))
        .await;
    assert_eq!(check.status, 0);
    let response = check.message.expect("a CheckResponse");
    let tag = tag_of(&response);
    (response, tag)
}

/// The body Envoy would forward after a CONTINUE_AND_REPLACE, and the
/// headers it sets.
fn replaced(response: ProcessingResponse) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
    let Some(EnvoyResponse::RequestBody(b)) = response.response else {
        panic!("{response:?}");
    };
    let common = b.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    let Mutation::Body(body) = common.body_mutation.unwrap().mutation.unwrap() else {
        panic!("not a body replacement");
    };
    let set = common
        .header_mutation
        .map(|headers| {
            headers
                .set_headers
                .iter()
                .map(|o| {
                    let h = o.header.as_ref().unwrap();
                    (h.key.clone(), h.bytes().to_vec())
                })
                .collect()
        })
        .unwrap_or_default();
    (body, set)
}

/// The reply to the backend's response headers: CONTINUE, so that the body
/// is inspected. Asserted in every test so that a failure later in the
/// stream is attributed to the right phase.
fn continued_response_headers(response: ProcessingResponse) {
    let Some(EnvoyResponse::ResponseHeaders(h)) = response.response else {
        panic!("not a response-headers reply: {response:?}");
    };
    assert_eq!(h.response.unwrap().status, response_status::CONTINUE);
}

fn continued_request_headers(response: ProcessingResponse) {
    let Some(EnvoyResponse::RequestHeaders(h)) = response.response else {
        panic!("not a request-headers reply: {response:?}");
    };
    assert_eq!(h.response.unwrap().status, response_status::CONTINUE);
}

fn released_body(response: ProcessingResponse) -> Vec<u8> {
    let Some(EnvoyResponse::ResponseBody(b)) = response.response else {
        panic!("{response:?}");
    };
    let common = b.response.unwrap();
    assert_eq!(common.status, response_status::CONTINUE_AND_REPLACE);
    let Mutation::Body(body) = common.body_mutation.unwrap().mutation.unwrap() else {
        panic!("not a body replacement");
    };
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_governed_read_is_authorised_forwarded_recorded_and_released() {
    let mut world = World::new();
    let token = world.credential();
    let (harness, gateway) = serve(&mut world, Some(600)).await;
    let mut envoy = harness.envoy().await;

    let (response, tag) = admitted(&mut envoy, &world, &token).await;
    let Some(HttpResponse::OkResponse(ok)) = &response.http_response else {
        panic!("not allowed: {response:?}");
    };
    assert!(ok.headers_to_remove.iter().any(|h| h == "authorization"));
    assert_eq!(
        gateway.route_slots_taken(&RouteId::parse(ROUTE).unwrap()),
        1
    );

    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.expect("a headers response"));

    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-001", 1)))
        .await;
    let (forwarded, set) = replaced(stream.next().await.expect("a body response"));
    assert_eq!(
        forwarded,
        canonical_tools_call(READ_TOOL, "inv-2026-001", 1),
        "the backend sees the canonical call the Engine authorised"
    );
    assert!(
        set.contains(&(
            "authorization".to_owned(),
            b"Bearer exchanged-backend-jwt.for-tests".to_vec()
        )),
        "the credential minted for the backend is set: {set:?}"
    );
    for (name, value) in [
        ("mcp-protocol-version", PROTOCOL),
        ("mcp-session-id", SESSION),
    ] {
        assert!(
            set.contains(&(name.to_owned(), value.as_bytes().to_vec())),
            "the backend receives {name}, written from the verified call: {set:?}"
        );
    }
    assert_eq!(
        world.exchange.asked.lock().unwrap().as_slice(),
        &[tatarus_core::ResourceUri::parse(CONNECTOR_RESOURCE).unwrap()],
        "the exchange was asked for the route's backend"
    );

    stream.send(&response_headers("200")).await;
    continued_response_headers(stream.next().await.expect("a response headers response"));
    stream.send(&response_body(&backend_result(1, false))).await;
    let released = released_body(stream.next().await.expect("a response body response"));
    let released: serde_json::Value = serde_json::from_slice(&released).unwrap();
    assert_eq!(released["id"], 1);
    assert_eq!(released["result"]["content"][0]["text"], "Invoice 2026-001");
    assert_eq!(stream.finish().await, 0);

    // The record: one intent naming the tool, backend and Registry version,
    // and one committed outcome. The slot stays taken for the minute.
    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    let intent = sorted.intents[0].statement();
    assert_eq!(intent.tool.as_str(), READ_TOOL);
    assert_eq!(intent.backend.as_str(), CONNECTOR_NAME);
    assert_eq!(intent.actor, agent());
    assert_eq!(intent.registry_version, 1);
    assert_eq!(
        intent.target,
        tatarus_core::ResourceUri::parse(CONNECTOR_RESOURCE).unwrap()
    );
    assert!(!intent.high_impact);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    assert_eq!(
        gateway.route_slots_taken(&RouteId::parse(ROUTE).unwrap()),
        1
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_for_another_pod_or_another_certificate_is_refused_at_check() {
    let mut world = World::new();
    let thumbprint = world.agent_thumbprint;
    let other_pod = world
        .credential_for(&pod(OTHER_POD), thumbprint)
        .compact_jws;
    let other_certificate = world
        .credential_for(
            &pod(AGENT_POD),
            sha256(b"a certificate the agent does not hold"),
        )
        .compact_jws;
    let (harness, _gateway) = serve(&mut world, Some(600)).await;
    let mut envoy = harness.envoy().await;

    for token in [other_pod, other_certificate, "not-a-token".to_owned()] {
        let headers = request_headers_of(&world, &token);
        let check = envoy
            .check(&check_request(
                Some(world.agent_certificate.clone()),
                Some(ROUTE),
                &as_refs(&headers),
            ))
            .await;
        let response = check.message.expect("a CheckResponse");
        assert_eq!(denied_status(&response), 401, "{response:?}");
    }
    assert_eq!(harness.server.waiting(), 0);
    assert!(world.replicas.sorted(&world.pki.roots).intents.is_empty());
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_workload_is_refused_at_check() {
    let mut world = World::new();
    let token = world.credential();
    let (harness, _gateway) = serve(&mut world, Some(600)).await;
    let mut envoy = harness.envoy().await;

    world.revoke(Selector {
        tenant: common::DOMAIN.to_owned(),
        kind: Kind::Workload,
        value: agent().to_string(),
    });
    let headers = request_headers_of(&world, &token);
    let check = envoy
        .check(&check_request(
            Some(world.agent_certificate.clone()),
            Some(ROUTE),
            &as_refs(&headers),
        ))
        .await;
    let response = check.message.expect("a CheckResponse");
    assert_eq!(denied_status(&response), 401, "{response:?}");
    assert_eq!(harness.server.waiting(), 0);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_tool_is_refused_before_the_engine_and_frees_its_slot() {
    let mut world = World::new();
    let token = world.credential();
    let (harness, gateway) = serve(&mut world, Some(600)).await;
    let mut envoy = harness.envoy().await;
    let route = RouteId::parse(ROUTE).unwrap();

    let (_response, tag) = admitted(&mut envoy, &world, &token).await;
    assert_eq!(gateway.route_slots_taken(&route), 1);
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.expect("a headers response"));
    stream
        .send(&request_body(&tools_call("drop_table", "inv-2026-001", 7)))
        .await;
    let (status, body) = immediate_status(&stream.next().await.expect("a refusal"));
    assert_eq!(status, 403, "{}", String::from_utf8_lossy(&body));
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["id"], 7, "the refusal carries the caller's request id");
    assert_eq!(stream.finish().await, 0);

    assert!(
        eventually(|| gateway.route_slots_taken(&route) == 0).await,
        "a call refused before dispatch gives its slot back"
    );
    assert!(world.replicas.sorted(&world.pki.roots).intents.is_empty());
    harness.stop().await;
}

/// A backend that serves the approved tools, after something else happened
/// while the gateway waited for the list.
struct Meanwhile<F>(F);

impl<F: Fn() + Send + Sync + 'static> ToolInventory for Meanwhile<F> {
    fn list(&self, backend: &BackendEntry) -> Result<Vec<Value>, InventoryUnavailable> {
        (self.0)();
        Ok(backend.tools.iter().map(|t| t.definition.clone()).collect())
    }
}

/// Sends one admitted read's body and returns the gateway's reply to it.
async fn read_body(envoy: &mut common::envoy::Client, tag: &str) -> ProcessingResponse {
    let mut stream = envoy.process().await;
    stream.send(&request_headers(tag, "/mcp")).await;
    continued_request_headers(stream.next().await.expect("a headers response"));
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-001", 1)))
        .await;
    stream.next().await.expect("a body response")
}

/// The status, reason and stage of a refused call, after checking that it left
/// no WAL append, no token exchange and no occupied route slot.
fn refused_without_a_trace(
    world: &World,
    gateway: &Gateway,
    reply: &ProcessingResponse,
) -> (i32, String, String) {
    let (status, body) = immediate_status(reply);
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let text = |member: &str| {
        body.pointer(&format!("/error/data/{member}"))
            .and_then(serde_json::Value::as_str)
            .unwrap()
            .to_owned()
    };
    assert_eq!(world.replicas.appends_attempted(), 0);
    assert!(world.exchange.asked.lock().unwrap().is_empty());
    assert_eq!(
        gateway.route_slots_taken(&RouteId::parse(ROUTE).unwrap()),
        0
    );
    (status, text("reason"), text("stage"))
}

/// Gate 2 found the credential valid. The tool list then took as long to fetch
/// as the credential had left to live.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_that_expires_while_the_tools_are_listed_is_refused() {
    for still_valid in [true, false] {
        let mut world = World::new();
        let thumbprint = world.agent_thumbprint;
        let minted = world.credential_for(&pod(AGENT_POD), thumbprint);
        let expiry = UnixMillis::from_secs(minted.claims.exp);
        let (clock, listed_at) = (
            world.clock.clone(),
            if still_valid {
                expiry.minus(Duration::from_millis(1))
            } else {
                expiry
            },
        );
        world.inventory = Arc::new(Meanwhile(move || clock.set(listed_at)));
        let (harness, gateway) = serve(&mut world, Some(600)).await;
        let mut envoy = harness.envoy().await;
        let (_, tag) = admitted(&mut envoy, &world, &minted.compact_jws).await;

        let reply = read_body(&mut envoy, &tag).await;

        if still_valid {
            replaced(reply);
        } else {
            assert_eq!(
                refused_without_a_trace(&world, &gateway, &reply),
                (401, "invalid_token".to_owned(), "gate4".to_owned())
            );
        }
        harness.stop().await;
    }
}

/// A new Registry version replaces the trust snapshot during the fetch.
/// Even with unchanged roots and working certificates, the caller must retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_is_refused_when_trust_is_replaced_while_the_tools_are_listed() {
    let mut world = World::new();
    let (first, second) = (world.credential(), world.credential());
    let live: Arc<OnceLock<Weak<Deployment<StubExchange>>>> = Arc::default();
    let next: Arc<Mutex<Option<TrustState>>> = Arc::default();
    world.inventory = Arc::new(Meanwhile({
        let (live, next) = (Arc::clone(&live), Arc::clone(&next));
        move || {
            if let Some(trust) = next.lock().unwrap().take() {
                let gateway = live.get().unwrap().upgrade().unwrap();
                gateway.replace_trust(trust).unwrap();
            }
        }
    }));
    let (harness, gateway) = serve(&mut world, Some(600)).await;
    assert!(live.set(Arc::downgrade(&gateway)).is_ok());
    let mut file = world.registry_file(Some(600));
    file.version = 2;
    let current = gateway.trust();
    *next.lock().unwrap() = Some(TrustState {
        registry: Arc::new(world.load_registry(&file)),
        roots: current.roots.clone(),
        working_certificates: current.working_certificates.clone(),
    });
    let mut envoy = harness.envoy().await;

    let (_, tag) = admitted(&mut envoy, &world, &first).await;
    let reply = read_body(&mut envoy, &tag).await;
    assert_eq!(gateway.trust().registry.version(), file.version);
    assert_eq!(
        refused_without_a_trace(&world, &gateway, &reply),
        (503, "stale_bundle".to_owned(), "gate4".to_owned())
    );

    let (_, tag) = admitted(&mut envoy, &world, &second).await;
    replaced(read_body(&mut envoy, &tag).await);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_assurance_denials_precede_intent_and_exchange() {
    let mut world = World::new();
    let token = world.credential();
    let (harness, gateway) = serve(&mut world, Some(600)).await;
    let mut envoy = harness.envoy().await;
    let route = RouteId::parse(ROUTE).unwrap();

    // The team permits add_note. Change only the signed evidence for the
    // same actor and call. The tool has no reviewed undo.
    let mut missing = world.registry_file(Some(600));
    missing.version = 2;
    let backend = missing.backends.first_mut().unwrap();
    *backend = backend.clone().without_commit_authorization();
    let mut standard = world.registry_file(Some(600));
    standard.version = 3;
    let entry = standard.routes.first_mut().unwrap();
    *entry = entry
        .clone()
        .with_assurance_profile(AssuranceProfile::Standard);
    let mut unverified = world.registry_file(Some(600));
    unverified.version = 4;
    let tools = &mut unverified.backends.first_mut().unwrap().tools;
    tools
        .iter_mut()
        .find(|tool| tool.name.as_str() == WRITE_TOOL)
        .unwrap()
        .backend_enforces_preview_digest = false;

    let mut quarantined = world.registry_file(Some(600));
    quarantined.version = 5;
    let review = quarantined
        .backends
        .first_mut()
        .unwrap()
        .review
        .as_mut()
        .unwrap();
    review.temporary_exception = true;
    review.review_due_at = common::NOW;

    let write = tools_call(WRITE_TOOL, "inv-2026-001", 7);
    let read = tools_call(READ_TOOL, "inv-2026-001", 7);
    let list = br#"{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}"#;
    for (file, request, reason) in [
        (missing, write.as_slice(), "tool_unavailable"),
        (standard, &write, "tool_unavailable"),
        (unverified, &write, "tool_unavailable"),
        (quarantined, &read, "tool_unavailable"),
        (world.registry_file_at(6), list, "unsupported_operation"),
    ] {
        world.reload_registry(&gateway, &file);
        let (_, tag) = admitted(&mut envoy, &world, &token).await;
        let mut stream = envoy.process().await;
        stream.send(&request_headers(&tag, "/mcp")).await;
        continued_request_headers(stream.next().await.unwrap());
        stream.send(&request_body(request)).await;
        let (status, body) = immediate_status(&stream.next().await.expect("a refusal"));
        assert_eq!(status, 403, "{}", String::from_utf8_lossy(&body));
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["id"], 7);
        assert_eq!(body["error"]["data"]["reason"], reason);
        assert_eq!(body["error"]["data"]["stage"], "gate4");
        assert!(body.get("result").is_none());
        assert_eq!(stream.finish().await, 0);
        assert!(eventually(|| gateway.route_slots_taken(&route) == 0).await);
        assert!(world.exchange.asked.lock().unwrap().is_empty());
        assert_eq!(world.replicas.appends_attempted(), 0);
    }
    harness.stop().await;
}

#[tokio::test]
async fn dispatch_rechecks_the_approved_route_at_the_review_boundary() {
    use tatarus_envoy::{ExtAuthzOutcome, InboundHeaderNames, RouteAudiencePort, check_ext_authz};
    use tatarus_extproc_server::peer::read_forwarded_certificate;
    use tatarus_extproc_server::{Gateway as _, RequestSink};
    use tatarus_pep::{Call, Ports, PresentedToken, Ruling};

    let mut world = World::new();
    let token = world.credential();
    let gateway = world.deployment(None);
    let route = RouteId::parse(ROUTE).unwrap();
    let mut file = world.registry_file_at(2);
    // A temporary exception expires for every tool. This exercises the
    // final route check using a read that can pass the task floor alone.
    file.backends
        .first_mut()
        .unwrap()
        .review
        .as_mut()
        .unwrap()
        .temporary_exception = true;
    let mut other = file.routes.first().unwrap().clone();
    other.id = RouteId::parse("records-v2").unwrap();
    file.routes.push(other.clone());
    world.reload_registry(&gateway, &file);

    let peer = read_forwarded_certificate(
        &world.agent_certificate,
        gateway.trust_domain(),
        common::NOW,
    )
    .unwrap();
    let mut parts = gateway.begin(&route, Some(&peer));
    let call = Call {
        trace_id: tatarus_core::TraceId::parse("0af7651916cd43dd8448eb211c80319c").unwrap(),
        route,
        caller: Some(peer.caller()),
        token: Some(PresentedToken::new(&token)),
        target: parts.target,
    };
    let names = InboundHeaderNames::new([":method", ":path", "authorization"]).unwrap();
    let ExtAuthzOutcome::Allow { admitted, .. } = check_ext_authz(&call, &names, &mut parts.ports)
    else {
        panic!("credential should pass admission");
    };
    let headers = mcp_headers()
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.as_bytes().to_vec()))
        .collect::<Vec<_>>();
    parts
        .ports
        .request_arrived(&headers, &tools_call(READ_TOOL, "inv-2026-001", 7));
    let reply = parts.ports.engine(&call, &admitted);
    let Ruling::Allow(cleared) = admitted.engine(reply) else {
        panic!("the signed proof and policy should initially allow this call");
    };
    // Pause after policy and before the last pre-WAL route lookup. A
    // second signed route with the same audience cannot stand in for it.
    assert!(parts.ports.route_audience(&call.route).is_some());
    let redirected = parts.ports.route_audience(&other.id);
    world.clock.set(common::NOW.plus(common::HOUR));
    assert!(parts.ports.route_audience(&call.route).is_none());
    assert!(redirected.is_none());
    gateway.settle(cleared.abandon());
    assert!(world.exchange.asked.lock().unwrap().is_empty());
    assert_eq!(world.replicas.appends_attempted(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_no_policy_permits_is_refused_by_the_engine_with_nothing_recorded() {
    let mut world = World::new();
    let token = world.credential();
    let (harness, gateway) = serve(&mut world, Some(600)).await;
    let mut envoy = harness.envoy().await;
    let route = RouteId::parse(ROUTE).unwrap();

    let (_response, tag) = admitted(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.expect("a headers response"));
    stream
        .send(&request_body(&tools_call(
            common::deployment::REFUND_TOOL,
            "inv-2026-001",
            3,
        )))
        .await;
    let (status, body) = immediate_status(&stream.next().await.expect("a refusal"));
    assert_eq!(status, 403, "{}", String::from_utf8_lossy(&body));
    assert_eq!(stream.finish().await, 0);
    assert!(eventually(|| gateway.route_slots_taken(&route) == 0).await);
    assert!(world.exchange.asked.lock().unwrap().is_empty());
    assert!(world.replicas.sorted(&world.pki.roots).intents.is_empty());
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_at_its_rate_refuses_the_next_call_at_check() {
    let mut world = World::new();
    let token = world.credential();
    let (harness, _gateway) = serve(&mut world, Some(1)).await;
    let mut envoy = harness.envoy().await;

    let (_first, _tag) = admitted(&mut envoy, &world, &token).await;
    let headers = request_headers_of(&world, &token);
    let check = envoy
        .check(&check_request(
            Some(world.agent_certificate.clone()),
            Some(ROUTE),
            &as_refs(&headers),
        ))
        .await;
    let response = check.message.expect("a CheckResponse");
    assert_eq!(denied_status(&response), 429, "{response:?}");
    assert_eq!(harness.server.waiting(), 1, "only the first call waits");
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_error_result_is_released_and_recorded_rejected() {
    let call = tools_call(READ_TOOL, "inv-2026-001", 1);
    let released = released_tool_error(mcp_headers(), &call).await;
    assert!(released["result"].get("resultType").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_modern_tool_error_without_a_result_type_is_released_as_complete() {
    let revision = "2026-07-28";
    let headers = vec![
        ("mcp-protocol-version", revision),
        ("mcp-method", "tools/call"),
        ("mcp-name", READ_TOOL),
    ];
    let mut call: serde_json::Value =
        serde_json::from_slice(&tools_call(READ_TOOL, "inv-2026-001", 1)).unwrap();
    call["params"]["_meta"] = serde_json::json!({
        "io.modelcontextprotocol/protocolVersion": revision,
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let released = released_tool_error(headers, &serde_json::to_vec(&call).unwrap()).await;
    assert_eq!(released["result"]["resultType"], "complete");
}

async fn released_tool_error(mcp: Vec<(&str, &str)>, call: &[u8]) -> serde_json::Value {
    let mut world = World::new();
    let token = world.credential();
    let (harness, _gateway) = serve(&mut world, Some(600)).await;
    let mut envoy = harness.envoy().await;

    let auth = World::check_headers(&token);
    let mut headers = as_refs(&auth);
    headers.extend(mcp);
    let (_, tag) = admitted_with_headers(&mut envoy, &world, &headers).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.expect("a headers response"));
    stream.send(&request_body(call)).await;
    let _forwarded = replaced(stream.next().await.expect("a body response"));
    stream.send(&response_headers("200")).await;
    continued_response_headers(stream.next().await.expect("a response headers response"));
    stream.send(&response_body(&backend_result(1, true))).await;
    let released = released_body(stream.next().await.expect("a response body response"));
    let released: serde_json::Value = serde_json::from_slice(&released).unwrap();
    assert_eq!(released.get("id").unwrap(), 1);
    assert_eq!(
        released.pointer("/result/content/0/text").unwrap(),
        "Invoice 2026-001"
    );
    assert_eq!(released.pointer("/result/isError").unwrap(), true);
    assert_eq!(stream.finish().await, 0);

    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(
        sorted.outcomes.first().unwrap().statement().outcome,
        Outcome::Rejected
    );
    harness.stop().await;
    released
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_success_never_proves_a_commit() {
    let mut world = World::new();
    let token = world.credential();
    let (harness, _gateway) = serve(&mut world, Some(600)).await;
    let mut envoy = harness.envoy().await;

    let (_response, tag) = admitted(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.expect("a headers response"));
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-001", 1)))
        .await;
    let _forwarded = replaced(stream.next().await.expect("a body response"));
    stream.send(&response_headers("200")).await;
    continued_response_headers(stream.next().await.expect("a response headers response"));
    stream.send(&response_body(b"<html>not json</html>")).await;
    let (status, _body) = immediate_status(&stream.next().await.expect("a withheld response"));
    assert_ne!(status, 200);
    assert_eq!(stream.finish().await, 0);

    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(
        sorted.outcomes[0].statement().outcome,
        Outcome::Unknown,
        "a 2xx the gateway cannot read is not commit evidence"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_service_outage_forwards_nothing_and_records_the_intent_not_sent() {
    let mut world = World::new();
    world.exchange.down = true;
    let token = world.credential();
    let (harness, _gateway) = serve(&mut world, Some(600)).await;
    let mut envoy = harness.envoy().await;

    let (_response, tag) = admitted(&mut envoy, &world, &token).await;
    let mut stream = envoy.process().await;
    stream.send(&request_headers(&tag, "/mcp")).await;
    continued_request_headers(stream.next().await.expect("a headers response"));
    stream
        .send(&request_body(&tools_call(READ_TOOL, "inv-2026-001", 1)))
        .await;
    let (status, _body) = immediate_status(&stream.next().await.expect("a refusal"));
    assert_eq!(status, 503);
    assert_eq!(stream.finish().await, 0);

    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(
        sorted.intents.len(),
        1,
        "the intent was logged before the exchange"
    );
    assert_eq!(sorted.outcomes.len(), 1);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::NotSent);
    harness.stop().await;
}
