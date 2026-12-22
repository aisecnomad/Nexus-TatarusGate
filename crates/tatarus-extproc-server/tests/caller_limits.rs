//! How much of the gateway one caller can hold, and what that leaves for the
//! others (`LIFE-029`, `DEP-242`).
//!
//! Most calls here withhold their body until the limits have been checked.
//! That holds one of the server's workers for as long as it waits.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use common::NOW;
use common::deployment::{
    CONNECTOR_NAME, OTHER_POD, READ_TOOL, ROUTE, SELF_SCOPE, StubExchange, World, backend_result,
    catalog_document, mcp_headers, open_session, pod, root_request, scope, tools_call,
};
use common::envoy::{
    Client, Harness, Stream, check_request, eventually, ext_authz_value, request_body,
    request_headers, response_body, response_headers, tag_of,
};
use common::{HOUR, spiffe};
use tatarus_core::{BackendName, Namespace, PersonId, ResourceUri, RouteId};
use tatarus_crypto::sha256;
use tatarus_extproc_server::deployment::{CallerLimits, Deployment};
use tatarus_extproc_server::proto::{HttpResponse, Response as EnvoyResponse};
use tatarus_registry::{AgentEntry, Grant};
use tatarus_token_service::{RevocationSet, RootMintRequest};

/// How many calls the server runs at once in these tests.
const WORKERS: usize = 8;

/// What a caller over its own limit is told.
const REFUSED: (i32, Option<&str>) = (429, Some("1"));

type Gateway = Deployment<StubExchange>;

/// A workload and one of its delegation trees.
#[derive(Clone)]
struct Caller {
    certificate: String,
    token: String,
}

struct Session {
    caller: Caller,
    id: String,
}

impl Caller {
    async fn initialize(self, envoy: &mut Client, world: &World) -> Session {
        world.renew_heartbeat();
        let id = open_session(envoy, &self.certificate, ROUTE, &self.token).await;
        Session { caller: self, id }
    }
}

/// The agent every test has, in a tree of its own.
fn finance(world: &mut World) -> Caller {
    Caller {
        certificate: world.agent_certificate.clone(),
        token: world.credential(),
    }
}

async fn serve(world: &mut World, gateway: &Arc<Gateway>, wait: Duration) -> Harness<Gateway> {
    Harness::start_gateway(
        Arc::clone(gateway),
        world.take_ca(),
        world.clock.clone(),
        |mut settings| {
            settings.max_in_flight = WORKERS;
            settings.pending_lifetime = wait;
            settings
        },
    )
    .await
}

/// Sends a call's headers. Returns its tag if it is admitted, and the status
/// and `Retry-After` if it is refused.
async fn headers_only(
    envoy: &mut Client,
    world: &World,
    session: &Session,
) -> Result<String, (i32, Option<String>)> {
    world.renew_heartbeat();
    let caller = &session.caller;
    let headers = World::check_headers(&caller.token);
    let headers: Vec<_> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .chain(mcp_headers(&session.id))
        .collect();
    let answer = envoy
        .check(&check_request(
            Some(caller.certificate.clone()),
            Some(ROUTE),
            &headers,
        ))
        .await
        .message
        .expect("a CheckResponse");
    let Some(HttpResponse::DeniedResponse(denied)) = &answer.http_response else {
        return Ok(tag_of(&answer));
    };
    let retry_after = denied.headers.iter().find(|option| {
        option
            .header
            .as_ref()
            .is_some_and(|header| header.key == "retry-after")
    });
    Err((
        denied.status.unwrap().code,
        retry_after.map(|option| ext_authz_value(option).to_owned()),
    ))
}

fn is_refused(answer: &Result<String, (i32, Option<String>)>) -> bool {
    let (status, retry_after) = REFUSED;
    *answer == Err((status, retry_after.map(str::to_owned)))
}

/// A forwarded call stays open until the test supplies its backend response.
async fn body(envoy: &mut Client, tag: &str, tool: &str) -> Option<Stream> {
    let mut stream = envoy.process().await;
    stream.send(&request_headers(tag, "/mcp")).await;
    let _continue = stream.next().await.unwrap();
    stream
        .send(&request_body(&tools_call(tool, "inv-1", 1)))
        .await;
    match stream.next().await.unwrap().response {
        Some(EnvoyResponse::RequestBody(_)) => Some(stream),
        Some(EnvoyResponse::ImmediateResponse(_)) => {
            assert_eq!(stream.finish().await, 0);
            None
        }
        other => panic!("neither forwarded nor refused: {other:?}"),
    }
}

async fn finish_read(mut stream: Stream) {
    stream.send(&response_headers("200")).await;
    assert!(matches!(
        stream.next().await.unwrap().response,
        Some(EnvoyResponse::ResponseHeaders(_))
    ));
    stream.send(&response_body(&backend_result(1, false))).await;
    assert!(matches!(
        stream.next().await.unwrap().response,
        Some(EnvoyResponse::ResponseBody(_))
    ));
    assert_eq!(stream.finish().await, 0);
}

/// End the held calls locally so their workers do not outlive the test.
async fn drain(envoy: &mut Client, held: Vec<String>) {
    for tag in held {
        assert!(body(envoy, &tag, "no_such_tool").await.is_none());
    }
}

/// The finding this limit answers: with headers alone, one delegation tree
/// could hold every worker, and every other caller was refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_tree_cannot_hold_the_whole_gateway() {
    let mut world = World::new();
    world.caller_limits = CallerLimits::new(WORKERS, Some(6), Some(3)).unwrap();
    let flood = finance(&mut world);
    let other = finance(&mut world);
    let gateway = world.deployment(Some(600));
    let harness = serve(&mut world, &gateway, Duration::from_secs(60)).await;
    let mut envoy = harness.envoy().await;
    let flood = flood.initialize(&mut envoy, &world).await;
    let other = other.initialize(&mut envoy, &world).await;

    let mut held = Vec::new();
    for _ in 0..WORKERS.saturating_mul(3) {
        let answer = headers_only(&mut envoy, &world, &flood).await;
        if let Ok(tag) = answer {
            held.push(tag);
        } else {
            assert!(is_refused(&answer), "{answer:?}");
        }
    }
    assert_eq!(held.len(), 3, "the tree's limit");

    // The refused calls took nothing that others share, and none of them
    // went anywhere.
    let route = RouteId::parse(ROUTE).unwrap();
    assert_eq!(gateway.route_slots_taken(&route), 3);
    assert!(world.exchange.asked.lock().unwrap().is_empty());
    assert_eq!(world.replicas.appends_attempted(), 0);

    // While the tree holds what it may, another one is served.
    let tag = headers_only(&mut envoy, &world, &other).await.unwrap();
    finish_read(body(&mut envoy, &tag, READ_TOOL).await.unwrap()).await;
    drain(&mut envoy, held).await;
    assert_eq!(gateway.route_slots_taken(&route), 1);
    harness.stop().await;
}

/// Adds an agent of another tenant to the Token Service's catalog, and to the
/// Registry file that the returned gateway has loaded.
fn with_second_tenant(world: &mut World) -> (Arc<Gateway>, Caller) {
    let id = spiffe("payments", "payout-agent");
    let name = BackendName::parse("payout-agent").unwrap();
    let resource = ResourceUri::parse("https://payout-agent.internal/a2a").unwrap();
    let issued = world
        .ca
        .as_ref()
        .unwrap()
        .issue_workload(&id, Some(&pod(OTHER_POD)), HOUR, world.now)
        .unwrap();

    let mut catalog = catalog_document();
    let mut agent = catalog.agents.first().unwrap().clone();
    agent.name = name.clone();
    agent.namespace = Namespace::parse("payments").unwrap();
    agent.spiffe_id = id.clone();
    agent.resource_uri = Some(resource.clone());
    agent.allowed_targets = BTreeMap::from([(name.clone(), BTreeSet::from([scope(SELF_SCOPE)]))]);
    catalog.agents.push(agent);
    world.token_service = world.token_service_for(&catalog);

    let gateway = world.deployment(None);
    let mut entry = AgentEntry::new(
        name.clone(),
        id,
        resource,
        PersonId::parse("person:owner-1").unwrap(),
    );
    // Initialization requires a grant on the route's backend. The test
    // exercises admission only and never sends this tenant's call onward.
    entry.grants.push(Grant {
        backend: BackendName::parse(CONNECTOR_NAME).unwrap(),
        scopes: vec![scope("records:read")],
    });
    let mut file = world.registry_file_at(2).with_agent(entry);
    file.edges.first_mut().unwrap().may_start.push(name.clone());
    world.reload_registry(&gateway, &file);

    let minted = world
        .token_service
        .mint_root(
            RootMintRequest {
                entry_agent: name.clone(),
                target_backend: name,
                ..root_request(&pod(OTHER_POD), sha256(issued.certificate_der()))
            },
            &world.roots,
            &RevocationSet::new(),
            NOW,
        )
        .unwrap();
    let caller = Caller {
        certificate: tatarus_extproc_server::peer::percent_encode(issued.cert_chain_pem()),
        token: minted.compact_jws,
    };
    (gateway, caller)
}

/// A tenant that opens many trees gets no more than its own part, and another
/// tenant is admitted through the same gateway.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_at_its_limit_leaves_room_for_another() {
    let mut world = World::new();
    world.caller_limits = CallerLimits::new(WORKERS, Some(4), Some(2)).unwrap();
    let (gateway, payments) = with_second_tenant(&mut world);
    let trees: Vec<_> = (0..WORKERS).map(|_| finance(&mut world)).collect();
    let harness = serve(&mut world, &gateway, Duration::from_secs(60)).await;
    let mut envoy = harness.envoy().await;
    // Each initialize needs a free place, so finish them before holding any calls.
    let mut sessions = Vec::new();
    for tree in trees {
        sessions.push(tree.initialize(&mut envoy, &world).await);
    }
    let payments = payments.initialize(&mut envoy, &world).await;

    let mut held = Vec::new();
    for tree in &sessions {
        let answer = headers_only(&mut envoy, &world, tree).await;
        if let Ok(tag) = answer {
            held.push(tag);
        } else {
            assert!(is_refused(&answer), "{answer:?}");
        }
    }
    assert_eq!(
        held.len(),
        4,
        "the tenant's limit, one call in each of four trees"
    );

    for _ in 0..2 {
        held.push(headers_only(&mut envoy, &world, &payments).await.unwrap());
    }
    let answer = headers_only(&mut envoy, &world, &payments).await;
    assert!(is_refused(&answer), "its tree has a limit too: {answer:?}");
    drain(&mut envoy, held).await;
    assert!(world.exchange.asked.lock().unwrap().is_empty());
    assert_eq!(world.replicas.appends_attempted(), 0);
    harness.stop().await;
}

/// The place is free again by the time the caller has its answer, whether the
/// call was sent or refused. A call that waits for its backend holds none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_gives_its_place_back_when_it_is_answered() {
    let mut world = World::new();
    world.caller_limits = CallerLimits::new(WORKERS, Some(1), Some(1)).unwrap();
    let caller = finance(&mut world);
    let gateway = world.deployment(None);
    let harness = serve(&mut world, &gateway, Duration::from_secs(60)).await;
    let mut envoy = harness.envoy().await;
    let caller = caller.initialize(&mut envoy, &world).await;

    let mut awaiting_backend = Vec::new();
    for (tool, forwarded) in [
        ("no_such_tool", false),
        (READ_TOOL, true),
        (READ_TOOL, true),
    ] {
        let tag = headers_only(&mut envoy, &world, &caller).await.unwrap();
        let second = headers_only(&mut envoy, &world, &caller).await;
        assert!(is_refused(&second), "{second:?}");
        let stream = body(&mut envoy, &tag, tool).await;
        assert_eq!(stream.is_some(), forwarded, "{tool}");
        awaiting_backend.extend(stream);
    }
    // Both reads reached dispatch before either backend answered.
    let pending = world.replicas.sorted(&world.pki.roots);
    assert_eq!(pending.intents.len(), 2);
    assert!(pending.outcomes.is_empty());
    for stream in awaiting_backend {
        finish_read(stream).await;
    }
    assert_eq!(world.replicas.sorted(&world.pki.roots).outcomes.len(), 2);
    harness.stop().await;
}

/// A call whose body never comes gives its place back when the server stops
/// waiting for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abandoned_call_gives_its_place_back() {
    let mut world = World::new();
    world.caller_limits = CallerLimits::new(WORKERS, Some(1), Some(1)).unwrap();
    let caller = finance(&mut world);
    let gateway = world.deployment(None);
    let harness = serve(&mut world, &gateway, Duration::from_millis(50)).await;
    let mut envoy = harness.envoy().await;
    let caller = caller.initialize(&mut envoy, &world).await;

    for _ in 0..3 {
        let deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_secs(20))
            .unwrap();
        while let Err(refused) = headers_only(&mut envoy, &world, &caller).await {
            assert!(is_refused(&Err(refused.clone())), "{refused:?}");
            assert!(tokio::time::Instant::now() < deadline, "the place is lost");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    // Workers release abandoned calls on their own deadlines. In production
    // the periodic sweep also removes expired tags. This harness has no timer.
    let route = RouteId::parse(ROUTE).unwrap();
    assert!(eventually(|| gateway.route_slots_taken(&route) == 0).await);
    assert!(
        eventually(|| {
            harness.server.sweep();
            harness.server.waiting() == 0
        })
        .await
    );
    harness.stop().await;
}

/// A call that the route's rate refuses does not use up its caller's limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_over_the_routes_rate_keeps_no_place() {
    let mut world = World::new();
    world.caller_limits = CallerLimits::new(WORKERS, Some(2), Some(2)).unwrap();
    let caller = finance(&mut world);
    let gateway = world.deployment(Some(1));
    let harness = serve(&mut world, &gateway, Duration::from_secs(60)).await;
    let mut envoy = harness.envoy().await;
    let caller = caller.initialize(&mut envoy, &world).await;

    let held = headers_only(&mut envoy, &world, &caller).await.unwrap();
    for _ in 0..4 {
        let answer = headers_only(&mut envoy, &world, &caller).await;
        // The rate says when its next slot is free, which is not in a second.
        let Err((429, Some(retry_after))) = &answer else {
            panic!("not refused for the rate: {answer:?}");
        };
        assert!(retry_after.parse::<u32>().unwrap() > 1, "{answer:?}");
    }
    drain(&mut envoy, vec![held]).await;
    assert_eq!(
        gateway.route_slots_taken(&RouteId::parse(ROUTE).unwrap()),
        0
    );
    harness.stop().await;
}
