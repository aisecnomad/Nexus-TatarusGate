//! Calls the gateway decides at the same time. They wait for OPA and for the
//! relationship store side by side (`OA2`, `RS3`), and a reload of the policy or
//! of the trust that overtakes one of them refuses it.
//!
//! Every call is in a delegation tree of its own: the behaviour detector
//! refuses a tree's sixth call to one tool in a row, whatever its timing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::Duration;

use common::deployment::{
    READ_TOOL, ROUTE, StubExchange, World, mcp_headers, open_session, tools_call,
};
use common::envoy::{Harness, check_request, request_body, request_headers, tag_of};
use tatarus_advisor_opa::{DecisionPath, MAX_DEADLINE, OpaAdvisor, OpaConfig};
use tatarus_core::{Namespace, RouteId, Subject};
use tatarus_engine::DecisionEngine;
use tatarus_extproc_server::deployment::{
    Deployment, RelationshipGate, RelationshipRouteRule, TrustState,
};
use tatarus_extproc_server::proto::{ProcessingResponse, Response as EnvoyResponse};
use tatarus_net::PeerCredPolicy;
use tatarus_relationship::{
    MAX_CACHE_ENTRIES, MAX_CACHE_TTL, RecordRef, Relation, RelationshipAdapter,
    RelationshipStorePort, StoreCheckReply, StoreError, StoreId, TaskId,
};
use tempfile::TempDir;
use tokio::sync::Barrier;

const CALLS: usize = 8;
const OPA_SOCKET: &str = "opa.sock";

/// Keep the listener and its request threads within the test's lifetime.
struct OpaServer {
    dir: TempDir,
    stopping: Arc<AtomicBool>,
    listener: Option<std::thread::JoinHandle<()>>,
}

impl Drop for OpaServer {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        // Wake accept without polling or sending a policy question.
        let _wake = UnixStream::connect(self.dir.path().join(OPA_SOCKET));
        if let Some(listener) = self.listener.take()
            && let Err(error) = listener.join()
            && !std::thread::panicking()
        {
            std::panic::resume_unwind(error);
        }
    }
}

/// An OPA that answers every question with `allow`, after `before_answer`.
/// Each connection has a thread of its own, so nothing here puts the
/// questions in line.
fn opa(before_answer: impl Fn() + Send + Sync + 'static) -> (OpaAdvisor, OpaServer) {
    fn read_request(stream: &mut UnixStream) -> Option<()> {
        let mut bytes = Vec::new();
        let mut chunk = [0_u8; 8192];
        loop {
            let read = stream.read(&mut chunk).ok().filter(|read| *read > 0)?;
            bytes.extend_from_slice(chunk.get(..read)?);
            let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(bytes.get(..end)?).to_ascii_lowercase();
            let body: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok())?;
            if bytes.len() >= end.checked_add(4)?.checked_add(body)? {
                return Some(());
            }
        }
    }
    let dir = TempDir::new().unwrap();
    let socket = dir.path().join(OPA_SOCKET);
    let listener = UnixListener::bind(&socket).unwrap();
    let stopping = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&stopping);
    let thread = std::thread::spawn(move || {
        std::thread::scope(|scope| {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let before_answer = &before_answer;
                scope.spawn(move || {
                    stream.set_read_timeout(Some(common::envoy::GENEROUS)).unwrap();
                    if read_request(&mut stream).is_none() {
                        return;
                    }
                    before_answer();
                    let body = r#"{"result":{"decision":"allow"}}"#;
                    // The adapter may have stopped waiting.
                    let _sent = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
    });
    let server = OpaServer {
        dir,
        stopping,
        listener: Some(thread),
    };
    let advisor = OpaAdvisor::start(OpaConfig {
        deadline: MAX_DEADLINE,
        ..OpaConfig::local(
            socket,
            PeerCredPolicy::current_process().unwrap(),
            DecisionPath::parse("/v1/data/tatarus/advisor/decision").unwrap(),
            Namespace::parse("opa").unwrap(),
        )
    })
    .unwrap();
    (advisor, server)
}

fn deployment(world: &World) -> Deployment<StubExchange> {
    world.build_deployment_with(
        Some(600),
        world.exchange.clone(),
        world
            .token_service
            .published_working_certificates()
            .to_vec(),
    )
}

async fn serve(
    world: &mut World,
    gateway: Arc<Deployment<StubExchange>>,
) -> Harness<Deployment<StubExchange>> {
    Harness::start_gateway(gateway, world.take_ca(), world.clock.clone(), |s| s).await
}

/// Admits one read for each token, releases all their bodies at the same
/// moment, and returns what the gateway tells Envoy to do with each.
async fn all_at_once(
    harness: &Harness<Deployment<StubExchange>>,
    world: &World,
    tokens: Vec<String>,
) -> Vec<ProcessingResponse> {
    let start = Arc::new(Barrier::new(tokens.len()));
    let mut calls = Vec::new();
    for (n, token) in (1_u64..).zip(tokens) {
        let mut envoy = harness.envoy().await;
        world.renew_heartbeat();
        let session = open_session(&mut envoy, &world.agent_certificate, ROUTE, &token).await;
        let mut headers = World::check_headers(&token);
        headers.extend(
            mcp_headers(&session)
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value.to_owned())),
        );
        let headers: Vec<_> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let check = envoy
            .check(&check_request(
                Some(world.agent_certificate.clone()),
                Some(ROUTE),
                &headers,
            ))
            .await;
        let tag = tag_of(&check.message.expect("a CheckResponse"));
        let start = Arc::clone(&start);
        calls.push(tokio::spawn(async move {
            let mut stream = envoy.process().await;
            stream.send(&request_headers(&tag, "/mcp")).await;
            let _continue = stream.next().await.unwrap();
            let body = request_body(&tools_call(READ_TOOL, &format!("inv-{n}"), n));
            start.wait().await;
            stream.send(&body).await;
            stream.next().await.unwrap()
        }));
    }
    let mut replies = Vec::new();
    for call in calls {
        replies.push(call.await.unwrap());
    }
    replies
}

/// The status, `Retry-After` and reason of a call the gateway refused.
fn refusal(reply: &ProcessingResponse) -> (i32, Option<String>, String) {
    let Some(EnvoyResponse::ImmediateResponse(refused)) = &reply.response else {
        panic!("the call was forwarded: {reply:?}");
    };
    let retry_after = refused.headers.as_ref().and_then(|headers| {
        headers.set_headers.iter().find_map(|option| {
            let header = option.header.as_ref()?;
            (header.key == "retry-after")
                .then(|| String::from_utf8(header.bytes().to_vec()).unwrap())
        })
    });
    let body: serde_json::Value = serde_json::from_slice(&refused.body).unwrap();
    (
        refused.status.unwrap().code,
        retry_after,
        body.pointer("/error/data/reason")
            .and_then(serde_json::Value::as_str)
            .unwrap()
            .to_owned(),
    )
}

/// Asked about one call at a time, OPA would never have two questions in hand.
/// Wake as soon as a second question arrives so answers return well inside
/// [`MAX_DEADLINE`] (50 ms), and retry only when a busy runner missed that
/// 50 ms advisor deadline (`dependency_unavailable`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_ask_opa_side_by_side() {
    let mut world = World::new();
    let pair = Arc::new((Mutex::new(0_usize), Condvar::new()));
    let most = Arc::new(AtomicUsize::new(0));
    let peak = Arc::clone(&most);
    let rendezvous = Arc::clone(&pair);
    let (advisor, _server) = opa(move || {
        let (lock, arrived) = &*rendezvous;
        let mut in_hand = lock.lock().unwrap();
        *in_hand = in_hand.saturating_add(1);
        peak.fetch_max(*in_hand, Ordering::SeqCst);
        arrived.notify_all();
        let (mut in_hand, _) = arrived
            .wait_timeout_while(in_hand, Duration::from_millis(25), |n| *n < 2)
            .unwrap();
        *in_hand = in_hand.saturating_sub(1);
    });
    let gateway = Arc::new(deployment(&world).with_opa_advisor(advisor));
    let harness = serve(&mut world, gateway).await;

    for _ in 0..10 {
        let tokens = (0..CALLS).map(|_| world.credential()).collect();
        let replies = all_at_once(&harness, &world, tokens).await;
        assert_eq!(replies.len(), CALLS);
        if most.load(Ordering::SeqCst) > 1 {
            break;
        }
        let any_timed_out = replies.iter().any(|reply| {
            matches!(reply.response, Some(EnvoyResponse::ImmediateResponse(_)))
                && refusal(reply).2 == "dependency_unavailable"
        });
        if !any_timed_out {
            break;
        }
    }

    assert!(
        most.load(Ordering::SeqCst) > 1,
        "OPA was asked about one call at a time"
    );
    harness.stop().await;
}

/// Holds every question until all the calls have asked theirs.
#[derive(Clone)]
struct Meeting {
    asked: Arc<(Mutex<usize>, Condvar)>,
    complete: Arc<AtomicUsize>,
}

impl RelationshipStorePort for Meeting {
    fn check(
        &mut self,
        _: &Subject,
        _: &Relation,
        _: &RecordRef,
        _: &TaskId,
        _: Duration,
    ) -> Result<StoreCheckReply, StoreError> {
        let (asked, arrived) = &*self.asked;
        let mut asked = asked.lock().unwrap();
        *asked = asked.saturating_add(1);
        arrived.notify_all();
        // Longer than any scheduler needs. Only a failing test waits this long.
        let (_asked, wait) = arrived
            .wait_timeout_while(asked, Duration::from_secs(4), |asked| *asked < CALLS)
            .unwrap();
        if !wait.timed_out() {
            self.complete.fetch_add(1, Ordering::SeqCst);
        }
        Ok(StoreCheckReply {
            user_has_relationship: true,
            record_in_task_scope: true,
            elapsed: Duration::ZERO,
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_ask_the_relationship_store_side_by_side() {
    let mut world = World::new();
    let tokens = (0..CALLS).map(|_| world.credential()).collect();
    let store = Meeting {
        asked: Arc::new((Mutex::new(0), Condvar::new())),
        complete: Arc::new(AtomicUsize::new(0)),
    };
    let rule = RelationshipRouteRule::new(
        Relation::parse("viewer").unwrap(),
        "record_id",
        "record",
        true,
    )
    .unwrap();
    let gate = RelationshipGate::new(
        RelationshipAdapter::new(MAX_CACHE_TTL, MAX_CACHE_ENTRIES),
        Box::new(store.clone()),
        Namespace::parse("finance").unwrap(),
        StoreId::parse("store-finance").unwrap(),
        BTreeMap::from([(RouteId::parse(ROUTE).unwrap(), rule)]),
    );
    let gateway = Arc::new(deployment(&world).with_relationship_gate(Arc::new(gate)));
    let harness = serve(&mut world, gateway).await;

    let replies = all_at_once(&harness, &world, tokens).await;

    // Whether each answer was inside the 50 ms deadline depends on how busy
    // the machine is. That the questions met does not.
    assert_eq!(replies.len(), CALLS);
    assert_eq!(store.complete.load(Ordering::SeqCst), CALLS);
    harness.stop().await;
}

/// Makes one call after another until OPA answers inside its deadline, which
/// a busy machine can miss: 50 ms. Runs `prepare` before each.
async fn answered_in_time(
    harness: &Harness<Deployment<StubExchange>>,
    world: &mut World,
    mut prepare: impl FnMut(),
) -> ProcessingResponse {
    for _ in 0..40 {
        prepare();
        let token = world.credential();
        let mut replies = all_at_once(harness, world, vec![token]).await;
        let reply = replies.pop().unwrap();
        let late = matches!(reply.response, Some(EnvoyResponse::ImmediateResponse(_)))
            && refusal(&reply).2 == "dependency_unavailable";
        if !late {
            return reply;
        }
    }
    panic!("OPA was too slow every time");
}

/// The Engine is replaced while OPA answers. The permit was made under the
/// old policy, so the call is refused before anything is recorded or minted,
/// and the caller is told to try again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_reload_while_opa_answers_refuses_the_call_it_overtook() {
    let mut world = World::new();
    let live: Arc<OnceLock<Weak<Deployment<StubExchange>>>> = Arc::default();
    // Made before each call: loading a policy can take longer than OPA has.
    let reloads: Arc<Mutex<Vec<DecisionEngine>>> = Arc::default();
    let asked = Arc::new(AtomicUsize::new(0));
    let (operator, engines, questions) =
        (Arc::clone(&live), Arc::clone(&reloads), Arc::clone(&asked));
    let (advisor, _server) = opa(move || {
        questions.fetch_add(1, Ordering::SeqCst);
        // Replaced under this lock, so no late answer can replace the Engine
        // once the list is cleared below.
        let mut engines = engines.lock().unwrap();
        if let Some(engine) = engines.pop()
            && let Some(gateway) = operator.get().and_then(Weak::upgrade)
        {
            gateway.replace_engine(engine);
        }
    });
    let gateway = Arc::new(deployment(&world).with_opa_advisor(advisor));
    assert!(live.set(Arc::downgrade(&gateway)).is_ok());
    let harness = serve(&mut world, Arc::clone(&gateway)).await;
    let registry = gateway.trust().registry.clone();

    let overtaken = answered_in_time(&harness, &mut world, || {
        let engine = World::engine(&registry);
        reloads.lock().unwrap().push(engine);
    })
    .await;

    assert_eq!(
        refusal(&overtaken),
        (503, Some("1".to_owned()), "stale_bundle".to_owned())
    );
    assert!(world.replicas.sorted(&world.pki.roots).intents.is_empty());
    assert!(world.exchange.asked.lock().unwrap().is_empty());
    assert_eq!(
        gateway.route_slots_taken(&RouteId::parse(ROUTE).unwrap()),
        0
    );
    assert_eq!(
        gateway.try_with_engine(|e| e.behaviour().tracked_trees()),
        Some(0)
    );

    // The next call is judged under the policy now in force. It still goes to
    // OPA: a replaced Engine does not forget the advisor.
    reloads.lock().unwrap().clear();
    let before = asked.load(Ordering::SeqCst);
    let next = answered_in_time(&harness, &mut world, || ()).await;
    assert!(matches!(next.response, Some(EnvoyResponse::RequestBody(_))));
    assert!(asked.load(Ordering::SeqCst) > before);
    harness.stop().await;
}

/// A new Registry version replaces the trust snapshot while OPA answers. The Engine
/// is the same, so it allows the call. The gateway must still not send what it
/// prepared under trust that is no longer in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trust_reload_while_opa_answers_refuses_the_call_it_overtook() {
    let mut world = World::new();
    let live: Arc<OnceLock<Weak<Deployment<StubExchange>>>> = Arc::default();
    let next: Arc<Mutex<Option<TrustState>>> = Arc::default();
    let (operator, reload) = (Arc::clone(&live), Arc::clone(&next));
    let (advisor, _server) = opa(move || {
        // Replaced under this lock, so no late answer can replace the trust
        // once the slot is cleared below.
        let mut reload = reload.lock().unwrap();
        if let Some(trust) = reload.take()
            && let Some(gateway) = operator.get().and_then(Weak::upgrade)
        {
            gateway.replace_trust(trust).unwrap();
        }
    });
    let gateway = Arc::new(deployment(&world).with_opa_advisor(advisor));
    assert!(live.set(Arc::downgrade(&gateway)).is_ok());
    let harness = serve(&mut world, Arc::clone(&gateway)).await;
    let current = gateway.trust();
    let mut file = world.registry_file(Some(600));
    let mut newer = (0..40)
        .map(|_| {
            file.version = file.version.saturating_add(1);
            TrustState {
                registry: Arc::new(world.load_registry(&file)),
                roots: current.roots.clone(),
                working_certificates: current.working_certificates.clone(),
            }
        })
        .collect::<Vec<_>>()
        .into_iter();

    let overtaken = answered_in_time(&harness, &mut world, || {
        *next.lock().unwrap() = newer.next();
    })
    .await;

    assert_eq!(
        refusal(&overtaken),
        (503, Some("1".to_owned()), "stale_bundle".to_owned())
    );
    assert!(world.replicas.sorted(&world.pki.roots).intents.is_empty());
    assert!(world.exchange.asked.lock().unwrap().is_empty());
    assert_eq!(
        gateway.route_slots_taken(&RouteId::parse(ROUTE).unwrap()),
        0
    );

    *next.lock().unwrap() = None;
    let after = answered_in_time(&harness, &mut world, || ()).await;
    assert!(matches!(
        after.response,
        Some(EnvoyResponse::RequestBody(_))
    ));
    harness.stop().await;
}
