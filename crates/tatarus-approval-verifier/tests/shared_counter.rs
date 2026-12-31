//! Shared WebAuthn authenticator counter and in-process approval handoff tests.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::{
    RP_ID, T0, TICKET_ID, TestWorld, Transport, group_hold_wire, loopback, sign_decision,
};
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use tatarus_approval::{AssertionError, RelyingParty, Ticket};
use tatarus_approval_verifier::wire::{AssertionSubmission, Decision, TicketIntake};
use tatarus_approval_verifier::{
    ApprovalHandoff, AuthenticatorCounterStore, BoxFuture, CounterError, DeskApi, DeskError,
    DeskLimits, HandoffRefused, IntakeError, LocalDesk, Notice, Notifier, NotifyError, OutcomeKind,
    RemoteDesk, StateWire, TicketDesk, TicketStatus,
};
use tatarus_core::{ManualClock, RuleId, TicketId, TrustDomain};
use tatarus_crypto::Secret;
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, ServerLimits, ServerTlsPolicy, serve,
    server_config,
};
use tatarus_registry::CredentialId;
use tokio::sync::oneshot;

const RULE: &str = "finance::transfer_approval";

#[derive(Default)]
struct SharedCounterFixture {
    counts: Mutex<BTreeMap<(String, String), u32>>,
    unavailable: AtomicBool,
}

impl AuthenticatorCounterStore for SharedCounterFixture {
    fn advance<'a>(
        &'a self,
        rp_id: &'a str,
        credential_id: &'a CredentialId,
        next_count: u32,
    ) -> BoxFuture<'a, Result<(), CounterError>> {
        let key = (rp_id.to_owned(), credential_id.as_str().to_owned());
        Box::pin(async move {
            if self.unavailable.load(Ordering::SeqCst) {
                return Err(CounterError::Unavailable);
            }
            let mut map = self.counts.lock().unwrap();
            if let Some(&stored) = map.get(&key)
                && (stored > 0 || next_count > 0)
                && next_count <= stored
            {
                return Err(CounterError::Rollback);
            }
            map.insert(key, next_count);
            Ok(())
        })
    }
}

struct BarrierCounter {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    first_result: Result<(), CounterError>,
}

impl AuthenticatorCounterStore for BarrierCounter {
    fn advance<'a>(
        &'a self,
        _rp_id: &'a str,
        _credential_id: &'a CredentialId,
        next_count: u32,
    ) -> BoxFuture<'a, Result<(), CounterError>> {
        Box::pin(async move {
            if next_count != 1 {
                return Ok(());
            }
            self.entered.notify_one();
            self.release.notified().await;
            self.first_result
        })
    }
}

struct OkNotifier;

impl Notifier for OkNotifier {
    fn notify(&self, _notices: &[Notice]) -> BoxFuture<'_, Result<(), NotifyError>> {
        Box::pin(async { Ok(()) })
    }
}

struct RecordingHandoff {
    tickets: Mutex<Vec<Ticket>>,
    refuse: AtomicBool,
}

impl RecordingHandoff {
    fn new(refuse: bool) -> Self {
        Self {
            tickets: Mutex::new(Vec::new()),
            refuse: AtomicBool::new(refuse),
        }
    }
}

impl ApprovalHandoff for RecordingHandoff {
    fn accept(&self, ticket: Ticket) -> Result<(), HandoffRefused> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err(HandoffRefused);
        }
        self.tickets.lock().unwrap().push(ticket);
        Ok(())
    }
}

fn new_desk(
    world: &TestWorld,
    clock: &Arc<ManualClock>,
    limits: DeskLimits,
    counters: Arc<dyn AuthenticatorCounterStore>,
) -> LocalDesk {
    LocalDesk::new(
        world.registry_with(|_| {}),
        RelyingParty::new(common::ORIGIN, RP_ID).unwrap(),
        Secret::new(&[7; 32]),
        clock.clone(),
        limits,
    )
    .with_authenticator_counter(counters)
}

fn build_submission(
    desk: &LocalDesk,
    world: &TestWorld,
    person: &str,
    challenge_id: String,
    h: &str,
    entry_code: Option<&str>,
    sign_count: u32,
) -> AssertionSubmission {
    let built = sign_decision(
        Decision::Approve.into(),
        desk.relying_party(),
        world.key_of(person),
        &challenge_id,
        h,
        sign_count,
    );
    AssertionSubmission {
        rule: RULE.to_owned(),
        decision: Decision::Approve,
        challenge_id,
        credential_id: world.credential_of(person),
        authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
        client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
        signature: tatarus_crypto::b64url_encode(&built.signature_der),
        entry_code: entry_code.map(str::to_owned),
        spc_used: false,
    }
}

async fn submit_once(
    desk: &LocalDesk,
    clock: &ManualClock,
    world: &TestWorld,
    ticket_id: &TicketId,
    person: &str,
    entry_code: Option<&str>,
    sign_count: u32,
) -> Result<tatarus_approval_verifier::AssertionOutcome, DeskError> {
    let rule = RuleId::parse(RULE).unwrap();
    let page = desk.page(ticket_id).await.unwrap();
    let challenge = desk
        .challenge(ticket_id, &rule, Decision::Approve)
        .await
        .unwrap();
    clock.advance(Duration::from_secs(4));
    let sub = build_submission(
        desk,
        world,
        person,
        challenge.challenge_id,
        &page.h,
        entry_code,
        sign_count,
    );
    desk.submit(ticket_id, sub).await
}

#[tokio::test]
async fn shared_counter_survives_desk_restart_and_blocks_cross_replica_replay() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let shared = Arc::new(SharedCounterFixture::default());

    let desk_a = new_desk(&world, &clock, DeskLimits::default(), shared.clone());
    let (receipt_a, _) = desk_a
        .intake(world.intake(
            TICKET_ID,
            vec![group_hold_wire(
                RULE,
                "finance-approvers",
                "finance-oncall",
                1,
            )],
            true,
        ))
        .unwrap();
    let tid_a = TicketId::parse(TICKET_ID).unwrap();
    let outcome = submit_once(
        &desk_a,
        &clock,
        &world,
        &tid_a,
        "person:alice",
        Some(&receipt_a.notice.code),
        5,
    )
    .await
    .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);
    drop(desk_a);

    // A fresh desk (restart or second replica) starts with an empty local map
    // but must still refuse replayed sign_count <= 5 via the shared authority.
    let desk_b = new_desk(&world, &clock, DeskLimits::default(), shared.clone());
    let second_id = "apr-0195f1e4-c000-7000-8000-000000000002";
    let (receipt_b, _) = desk_b
        .intake(world.intake(
            second_id,
            vec![group_hold_wire(
                RULE,
                "finance-approvers",
                "finance-oncall",
                1,
            )],
            true,
        ))
        .unwrap();
    let tid_b = TicketId::parse(second_id).unwrap();

    let replay = submit_once(
        &desk_b,
        &clock,
        &world,
        &tid_b,
        "person:alice",
        Some(&receipt_b.notice.code),
        5,
    )
    .await;
    assert!(matches!(
        replay,
        Err(DeskError::Assertion(AssertionError::ClonedAuthenticator))
    ));

    let older = submit_once(
        &desk_b,
        &clock,
        &world,
        &tid_b,
        "person:alice",
        Some(&receipt_b.notice.code),
        4,
    )
    .await;
    assert!(matches!(
        older,
        Err(DeskError::Assertion(AssertionError::ClonedAuthenticator))
    ));

    let next = submit_once(
        &desk_b,
        &clock,
        &world,
        &tid_b,
        "person:alice",
        Some(&receipt_b.notice.code),
        6,
    )
    .await
    .unwrap();
    assert_eq!(next.outcome, OutcomeKind::Approved);
}

#[tokio::test]
async fn counter_outage_fails_closed_without_recording_or_voiding_ticket() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let shared = Arc::new(SharedCounterFixture::default());
    shared.unavailable.store(true, Ordering::SeqCst);

    let desk = new_desk(&world, &clock, DeskLimits::default(), shared.clone());
    let (receipt, _) = desk
        .intake(world.intake(
            TICKET_ID,
            vec![group_hold_wire(
                RULE,
                "finance-approvers",
                "finance-oncall",
                1,
            )],
            true,
        ))
        .unwrap();
    let tid = TicketId::parse(TICKET_ID).unwrap();

    let err = submit_once(
        &desk,
        &clock,
        &world,
        &tid,
        "person:alice",
        Some(&receipt.notice.code),
        1,
    )
    .await;
    assert!(matches!(err, Err(DeskError::Unavailable)));
    assert_eq!(desk.status(&tid).unwrap().state, StateWire::Pending);

    shared.unavailable.store(false, Ordering::SeqCst);
    let ok = submit_once(
        &desk,
        &clock,
        &world,
        &tid,
        "person:alice",
        Some(&receipt.notice.code),
        1,
    )
    .await
    .unwrap();
    assert_eq!(ok.outcome, OutcomeKind::Approved);
}

#[tokio::test]
async fn shared_counter_rollback_counts_toward_refusal_limit() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let shared = Arc::new(SharedCounterFixture::default());
    shared
        .counts
        .lock()
        .unwrap()
        .insert((RP_ID.to_owned(), world.credential_of("person:alice")), 10);

    let desk = new_desk(
        &world,
        &clock,
        DeskLimits {
            max_refused_assertions: 2,
            ..DeskLimits::default()
        },
        shared,
    );
    let (receipt, _) = desk
        .intake(world.intake(
            TICKET_ID,
            vec![group_hold_wire(
                RULE,
                "finance-approvers",
                "finance-oncall",
                1,
            )],
            true,
        ))
        .unwrap();
    let tid = TicketId::parse(TICKET_ID).unwrap();

    let first = submit_once(
        &desk,
        &clock,
        &world,
        &tid,
        "person:alice",
        Some(&receipt.notice.code),
        9,
    )
    .await;
    assert!(matches!(
        first,
        Err(DeskError::Assertion(AssertionError::ClonedAuthenticator))
    ));
    let second = submit_once(
        &desk,
        &clock,
        &world,
        &tid,
        "person:alice",
        Some(&receipt.notice.code),
        10,
    )
    .await;
    assert!(matches!(second, Err(DeskError::Exhausted)));
    assert_eq!(desk.status(&tid).unwrap().state, StateWire::Void);
}

#[tokio::test]
async fn registry_revocation_during_counter_roundtrip_blocks_approval() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let barrier = Arc::new(BarrierCounter {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        first_result: Ok(()),
    });
    let desk = Arc::new(new_desk(&world, &clock, DeskLimits::default(), barrier));
    let (receipt, _) = desk
        .intake(world.intake(
            TICKET_ID,
            vec![group_hold_wire(
                RULE,
                "finance-approvers",
                "finance-oncall",
                1,
            )],
            true,
        ))
        .unwrap();
    let tid = TicketId::parse(TICKET_ID).unwrap();
    let rule = RuleId::parse(RULE).unwrap();
    let page = desk.page(&tid).await.unwrap();
    let challenge = desk
        .challenge(&tid, &rule, Decision::Approve)
        .await
        .unwrap();
    clock.advance(Duration::from_secs(4));
    let submission = build_submission(
        &desk,
        &world,
        "person:alice",
        challenge.challenge_id,
        &page.h,
        Some(&receipt.notice.code),
        1,
    );

    let submit_task = {
        let desk = Arc::clone(&desk);
        let tid = tid.clone();
        tokio::spawn(async move { desk.submit(&tid, submission).await })
    };
    entered.notified().await;

    // Reload Registry revoking Alice while the counter call is in flight.
    let revoked_registry = world.registry_with(|doc| {
        doc.approvers
            .iter_mut()
            .find(|a| a.person.as_str() == "person:alice")
            .unwrap()
            .revoked = true;
    });
    desk.replace_registry(revoked_registry);
    release.notify_one();

    let result = submit_task.await.unwrap();
    assert!(
        result.is_err(),
        "revoked approver must not be admitted after counter await"
    );
    assert_eq!(desk.status(&tid).unwrap().state, StateWire::Pending);
}

fn single_approval(world: &TestWorld, id: &str) -> TicketIntake {
    world.intake(
        id,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    )
}

#[tokio::test]
async fn a_late_counter_response_cannot_approve_after_a_higher_count_or_void_a_replacement() {
    let world = TestWorld::new();
    let tid = TicketId::parse(TICKET_ID).unwrap();
    for first_result in [Ok(()), Err(CounterError::Rollback)] {
        let clock = Arc::new(ManualClock::new(T0));
        let counter = Arc::new(BarrierCounter {
            entered: Arc::default(),
            release: Arc::default(),
            first_result,
        });
        let desk = new_desk(
            &world,
            &clock,
            DeskLimits {
                max_refused_assertions: 1,
                ..DeskLimits::default()
            },
            counter.clone(),
        );
        let (first, _) = desk.intake(single_approval(&world, TICKET_ID)).unwrap();
        let slow = submit_once(
            &desk,
            &clock,
            &world,
            &tid,
            "person:alice",
            Some(&first.notice.code),
            1,
        );
        tokio::pin!(slow);
        tokio::select! {
            () = counter.entered.notified() => {},
            result = &mut slow => panic!("counter request already finished: {result:?}"),
        }
        if first_result.is_ok() {
            let other = "apr-0195f1e4-c000-7000-8000-000000000002";
            let (second, _) = desk.intake(single_approval(&world, other)).unwrap();
            let result = submit_once(
                &desk,
                &clock,
                &world,
                &TicketId::parse(other).unwrap(),
                "person:alice",
                Some(&second.notice.code),
                2,
            )
            .await
            .unwrap();
            assert_eq!(result.outcome, OutcomeKind::Approved);
        } else {
            assert!(desk.take(&tid).is_some());
            desk.intake(single_approval(&world, TICKET_ID)).unwrap();
        }
        counter.release.notify_one();
        if first_result.is_ok() {
            assert!(matches!(slow.await, Err(DeskError::Exhausted)));
            assert_eq!(desk.status(&tid).unwrap().state, StateWire::Void);
        } else {
            assert!(matches!(
                slow.await,
                Err(DeskError::Assertion(AssertionError::ClonedAuthenticator))
            ));
            assert_eq!(desk.status(&tid).unwrap().state, StateWire::Pending);
        }
    }
}

struct InspectHandoff {
    desk: std::sync::Weak<LocalDesk>,
    intake: TicketIntake,
    client: Client,
    destination: Destination,
}

impl ApprovalHandoff for InspectHandoff {
    fn accept(&self, ticket: Ticket) -> Result<(), HandoffRefused> {
        let desk = self.desk.upgrade().unwrap();
        // The desk must be unlocked, the ticket inaccessible and its ID
        // reserved throughout the callback. No approval is visible yet.
        assert!(desk.status(ticket.ticket_id()).is_none());
        assert!(desk.take(ticket.ticket_id()).is_none());
        // Poll from the authorized processor while the transfer is outstanding.
        // A 404 would cause it to discard the pending ceremony permanently.
        let path = format!("/v1/tickets/{}", ticket.ticket_id().as_str());
        let (status, _) = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(send_mtls(
                &self.client,
                &self.destination,
                Method::GET,
                &path,
                None,
            ))
        });
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(matches!(
            desk.intake(self.intake.clone()),
            Err(IntakeError::Duplicate)
        ));
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handoff_reserves_the_id_until_expiry_even_under_capacity_pressure() {
    let world = TestWorld::new();
    let transport = Transport::new();
    let clock = transport.clock.clone();
    let desk = Arc::new(new_desk(
        &world,
        &clock,
        DeskLimits {
            max_tickets: 1,
            ..DeskLimits::default()
        },
        Arc::new(SharedCounterFixture::default()),
    ));
    let api = Arc::new(DeskApi::new(
        desk.clone(),
        Arc::new(OkNotifier),
        BTreeSet::from([transport.spiffe("engine")]),
        BTreeSet::new(),
    ));
    let (destination, stop, server) = start_api_server(&transport, api.clone()).await;
    let intake = single_approval(&world, TICKET_ID);
    let tid = TicketId::parse(TICKET_ID).unwrap();
    assert!(api.attach_handoff(Arc::new(InspectHandoff {
        desk: Arc::downgrade(&desk),
        intake: intake.clone(),
        client: Client::new(transport.source("engine")),
        destination,
    })));
    let (receipt, _) = desk.intake(intake.clone()).unwrap();
    submit_once(
        &desk,
        &clock,
        &world,
        &tid,
        "person:alice",
        Some(&receipt.notice.code),
        1,
    )
    .await
    .unwrap();
    assert_eq!(desk.held(), 0);
    assert!(matches!(
        desk.intake(intake.clone()),
        Err(IntakeError::Duplicate)
    ));
    let mut other = single_approval(&world, "apr-0195f1e4-c000-7000-8000-000000000002");
    assert!(matches!(desk.intake(other.clone()), Err(IntakeError::Full)));
    assert_eq!(desk.status(&tid).unwrap().state, StateWire::Approved);
    stop.send(()).unwrap();
    server.await.unwrap();
    clock.set(intake.subject.expires_at);
    assert!(desk.status(&tid).is_none());
    other.created_at = intake.subject.expires_at;
    other.subject.expires_at = other.created_at.plus(tatarus_approval::SINGLE_APPROVER_TTL);
    desk.intake(other).unwrap();
}

struct LiveStateHandoff {
    state: std::sync::Mutex<tatarus_approval_verifier::HandoffTicketState>,
}

impl ApprovalHandoff for LiveStateHandoff {
    fn accept(&self, _ticket: Ticket) -> Result<(), HandoffRefused> {
        Ok(())
    }

    fn handed_off_state(
        &self,
        _ticket: &TicketId,
        _now: tatarus_core::UnixMillis,
    ) -> tatarus_approval_verifier::HandoffTicketState {
        *self.state.lock().unwrap()
    }
}

#[tokio::test]
async fn handed_off_status_fails_closed_when_recipient_evicts_ticket() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = Arc::new(new_desk(
        &world,
        &clock,
        DeskLimits::default(),
        Arc::new(SharedCounterFixture::default()),
    ));
    let api = DeskApi::new(
        desk.clone(),
        Arc::new(OkNotifier),
        BTreeSet::new(),
        BTreeSet::new(),
    );
    let handoff = Arc::new(LiveStateHandoff {
        state: std::sync::Mutex::new(tatarus_approval_verifier::HandoffTicketState::Known(
            StateWire::Approved,
        )),
    });
    assert!(api.attach_handoff(handoff.clone()));

    let intake = single_approval(&world, TICKET_ID);
    let tid = TicketId::parse(TICKET_ID).unwrap();
    let (receipt, _) = desk.intake(intake).unwrap();
    submit_once(
        &desk,
        &clock,
        &world,
        &tid,
        "person:alice",
        Some(&receipt.notice.code),
        1,
    )
    .await
    .unwrap();
    assert_eq!(desk.status(&tid).unwrap().state, StateWire::Approved);

    *handoff.state.lock().unwrap() =
        tatarus_approval_verifier::HandoffTicketState::Known(StateWire::Redeemed);
    assert_eq!(desk.status(&tid).unwrap().state, StateWire::Redeemed);

    *handoff.state.lock().unwrap() =
        tatarus_approval_verifier::HandoffTicketState::EvictedOrUnavailable;
    assert!(desk.status(&tid).is_none());
}

async fn start_api_server(
    transport: &Transport,
    api: Arc<DeskApi>,
) -> (
    Destination,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<tatarus_net::ShutdownReport>,
) {
    let tls = server_config(
        transport.source("approval-desk"),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([TrustDomain::parse(common::DOMAIN).unwrap()]),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let (listener, port) = loopback().await;
    let (stop_tx, stop_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        serve(
            listener,
            tls,
            ServerLimits::default(),
            move |request, peer| {
                let api = Arc::clone(&api);
                async move { api.handle(request, &peer).await }
            },
            async move {
                drop(stop_rx.await);
            },
        )
        .await
    });
    let dest = Destination {
        address: Address::new("127.0.0.1", port).unwrap(),
        expected: ExpectedServer::Exact(transport.spiffe("approval-desk")),
    };
    (dest, stop_tx, task)
}

async fn send_mtls(
    client: &Client,
    dest: &Destination,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(path);
    if body.is_some() {
        builder = builder.header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    let req = builder
        .body(Full::new(Bytes::from(body.unwrap_or_default())))
        .unwrap();
    let resp = client
        .send(dest, req, Duration::from_secs(5))
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes)
}

#[tokio::test]
async fn desk_api_handoff_moves_approved_ticket_and_fails_closed_on_refusal() {
    let world = TestWorld::new();
    let transport = Transport::new();
    let intake_client = Client::new(transport.source("engine"));

    // 1. Successful handoff moves Ticket out of LocalDesk while preserving intake status.
    let shared = Arc::new(SharedCounterFixture::default());
    let desk = Arc::new(new_desk(
        &world,
        &transport.clock,
        DeskLimits::default(),
        shared,
    ));
    let handoff = Arc::new(RecordingHandoff::new(false));
    let api = Arc::new(DeskApi::new(
        Arc::clone(&desk),
        Arc::new(OkNotifier),
        BTreeSet::from([transport.spiffe("engine")]),
        BTreeSet::from([transport.spiffe("approval-verifier")]),
    ));
    assert!(api.attach_handoff(handoff.clone()));
    assert!(!api.attach_handoff(handoff.clone()));

    let (dest, stop, task) = start_api_server(&transport, api).await;
    let remote = RemoteDesk::new(
        Client::new(transport.source("approval-verifier")),
        dest.clone(),
        Duration::from_secs(5),
    );

    let intake_body = serde_json::to_vec(&world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    ))
    .unwrap();
    let (status, bytes) = send_mtls(
        &intake_client,
        &dest,
        Method::POST,
        "/v1/tickets",
        Some(intake_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let receipt: tatarus_approval_verifier::IntakeReceipt = serde_json::from_slice(&bytes).unwrap();

    let tid = TicketId::parse(TICKET_ID).unwrap();
    let rule = RuleId::parse(RULE).unwrap();
    let page = remote.page(&tid).await.unwrap();
    let challenge = remote
        .challenge(&tid, &rule, Decision::Approve)
        .await
        .unwrap();
    transport.clock.advance(Duration::from_secs(4));
    let sub = build_submission(
        &desk,
        &world,
        "person:alice",
        challenge.challenge_id,
        &page.h,
        Some(&receipt.notice.code),
        1,
    );
    let outcome = remote.submit(&tid, sub).await.unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);
    assert_eq!(handoff.tickets.lock().unwrap().len(), 1);
    assert_eq!(desk.held(), 0);

    // Ceremony caller now gets unknown_ticket; intake caller still sees approved status.
    assert!(matches!(
        remote.page(&tid).await,
        Err(DeskError::UnknownTicket)
    ));
    let (status, status_bytes) = send_mtls(
        &intake_client,
        &dest,
        Method::GET,
        &format!("/v1/tickets/{TICKET_ID}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ticket_status: TicketStatus = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(ticket_status.state, StateWire::Approved);

    // Re-registering the same unexpired ticket_id is refused.
    let (status, _) = send_mtls(
        &intake_client,
        &dest,
        Method::POST,
        "/v1/tickets",
        Some(intake_body),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    stop.send(()).unwrap();
    task.await.unwrap();

    // 2. When handoff refuses, DeskApi fails closed with 503 unavailable.
    let desk_fail = Arc::new(new_desk(
        &world,
        &transport.clock,
        DeskLimits::default(),
        Arc::new(SharedCounterFixture::default()),
    ));
    let failing_handoff = Arc::new(RecordingHandoff::new(true));
    let api_fail = Arc::new(DeskApi::new(
        Arc::clone(&desk_fail),
        Arc::new(OkNotifier),
        BTreeSet::from([transport.spiffe("engine")]),
        BTreeSet::from([transport.spiffe("approval-verifier")]),
    ));
    assert!(api_fail.attach_handoff(failing_handoff));
    let (dest2, stop2, task2) = start_api_server(&transport, api_fail).await;
    let remote2 = RemoteDesk::new(
        Client::new(transport.source("approval-verifier")),
        dest2.clone(),
        Duration::from_secs(5),
    );
    let tid2 = "apr-0195f1e4-c000-7000-8000-000000000009";
    let (status, bytes2) = send_mtls(
        &intake_client,
        &dest2,
        Method::POST,
        "/v1/tickets",
        Some(
            serde_json::to_vec(&world.intake(
                tid2,
                vec![group_hold_wire(
                    RULE,
                    "finance-approvers",
                    "finance-oncall",
                    1,
                )],
                true,
            ))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let receipt2: tatarus_approval_verifier::IntakeReceipt =
        serde_json::from_slice(&bytes2).unwrap();
    let tid2_parsed = TicketId::parse(tid2).unwrap();
    let page2 = remote2.page(&tid2_parsed).await.unwrap();
    let chal2 = remote2
        .challenge(&tid2_parsed, &rule, Decision::Approve)
        .await
        .unwrap();
    transport.clock.advance(Duration::from_secs(4));
    let sub2 = build_submission(
        &desk_fail,
        &world,
        "person:alice",
        chal2.challenge_id,
        &page2.h,
        Some(&receipt2.notice.code),
        1,
    );
    let err = remote2.submit(&tid2_parsed, sub2).await;
    assert!(matches!(
        err,
        Err(DeskError::Remote { status: 503, .. }) | Err(DeskError::Unavailable)
    ));
    assert!(desk_fail.status(&tid2_parsed).is_none());
    assert!(matches!(
        desk_fail.intake(single_approval(&world, tid2)),
        Err(IntakeError::Duplicate)
    ));
    stop2.send(()).unwrap();
    task2.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_and_void_hide_foreign_tickets_and_undelivered_intake() {
    async fn check_status(
        owner: &Client,
        foreign: &Client,
        dest: &Destination,
        expected: StatusCode,
    ) {
        let path = format!("/v1/tickets/{TICKET_ID}");
        let (status, _) = send_mtls(owner, dest, Method::GET, &path, None).await;
        assert_eq!(status, expected);
        let hidden = send_mtls(foreign, dest, Method::GET, &path, None).await;
        let unknown = send_mtls(foreign, dest, Method::GET, "/v1/tickets/unknown", None).await;
        assert_eq!(hidden.0, StatusCode::NOT_FOUND);
        assert_eq!(hidden, unknown);
    }

    struct VoidInspectHandoff {
        owner: Client,
        foreign: Client,
        destination: Destination,
    }

    impl ApprovalHandoff for VoidInspectHandoff {
        fn accept(&self, ticket: Ticket) -> Result<(), HandoffRefused> {
            let path = format!("/v1/tickets/{}/void", ticket.ticket_id().as_str());
            tokio::task::block_in_place(|| {
                let handle = tokio::runtime::Handle::current();
                handle.block_on(check_status(
                    &self.owner,
                    &self.foreign,
                    &self.destination,
                    StatusCode::SERVICE_UNAVAILABLE,
                ));
                let (foreign_status, _) = handle.block_on(send_mtls(
                    &self.foreign,
                    &self.destination,
                    Method::POST,
                    &path,
                    None,
                ));
                assert_eq!(
                    foreign_status,
                    StatusCode::NOT_FOUND,
                    "foreign caller must not see in-flight handoff reservation"
                );
                let (owner_status, _) = handle.block_on(send_mtls(
                    &self.owner,
                    &self.destination,
                    Method::POST,
                    &path,
                    None,
                ));
                assert_eq!(
                    owner_status,
                    StatusCode::CONFLICT,
                    "creator sees non-pending conflict during handoff"
                );
            });
            Ok(())
        }
    }

    struct LazyNotifier {
        owner: Client,
        foreign: Client,
        dest: Arc<std::sync::OnceLock<Destination>>,
    }

    impl Notifier for LazyNotifier {
        fn notify(
            &self,
            notices: &[Notice],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), NotifyError>> + Send>>
        {
            let id = notices[0].notice.ticket_id.clone();
            let owner = self.owner.clone();
            let foreign = self.foreign.clone();
            let dest = self.dest.get().unwrap().clone();
            Box::pin(async move {
                check_status(&owner, &foreign, &dest, StatusCode::NOT_FOUND).await;
                let path = format!("/v1/tickets/{id}/void");
                let (owner_status, _) = send_mtls(&owner, &dest, Method::POST, &path, None).await;
                assert_eq!(
                    owner_status,
                    StatusCode::NOT_FOUND,
                    "undelivered intake reservation must remain invisible to creator on void"
                );
                let (foreign_status, _) =
                    send_mtls(&foreign, &dest, Method::POST, &path, None).await;
                assert_eq!(
                    foreign_status,
                    StatusCode::NOT_FOUND,
                    "undelivered intake reservation must remain invisible to foreign callers on void"
                );
                Ok(())
            })
        }
    }

    let world = TestWorld::new();
    let transport = Transport::new();
    let clock = transport.clock.clone();
    let desk = Arc::new(new_desk(
        &world,
        &clock,
        DeskLimits::default(),
        Arc::new(SharedCounterFixture::default()),
    ));
    let owner_client = Client::new(transport.source("engine"));
    let foreign_client = Client::new(transport.source("other-engine"));
    let notifier_dest: Arc<std::sync::OnceLock<Destination>> = Arc::new(std::sync::OnceLock::new());

    let api = Arc::new(DeskApi::new(
        Arc::clone(&desk),
        Arc::new(LazyNotifier {
            owner: owner_client.clone(),
            foreign: foreign_client.clone(),
            dest: Arc::clone(&notifier_dest),
        }),
        BTreeSet::from([transport.spiffe("engine"), transport.spiffe("other-engine")]),
        BTreeSet::from([transport.spiffe("approval-verifier")]),
    ));
    let (destination, stop, server) = start_api_server(&transport, Arc::clone(&api)).await;
    notifier_dest.set(destination.clone()).unwrap();
    assert!(api.attach_handoff(Arc::new(VoidInspectHandoff {
        owner: owner_client.clone(),
        foreign: foreign_client.clone(),
        destination: destination.clone(),
    })));

    let intake_body = serde_json::to_vec(&single_approval(&world, TICKET_ID)).unwrap();
    let (created, body) = send_mtls(
        &owner_client,
        &destination,
        Method::POST,
        "/v1/tickets",
        Some(intake_body),
    )
    .await;
    assert_eq!(created, StatusCode::CREATED);
    let receipt: tatarus_approval_verifier::IntakeReceipt = serde_json::from_slice(&body).unwrap();
    let tid = TicketId::parse(TICKET_ID).unwrap();
    let void_path = format!("/v1/tickets/{TICKET_ID}/void");

    // Pending ticket: foreign caller gets 404.
    check_status(&owner_client, &foreign_client, &destination, StatusCode::OK).await;
    let (pending_foreign, _) = send_mtls(
        &foreign_client,
        &destination,
        Method::POST,
        &void_path,
        None,
    )
    .await;
    assert_eq!(pending_foreign, StatusCode::NOT_FOUND);

    // Approve & hand off (triggers VoidInspectHandoff mid-handoff assertions).
    submit_once(
        &desk,
        &clock,
        &world,
        &tid,
        "person:alice",
        Some(&receipt.notice.code),
        1,
    )
    .await
    .unwrap();

    // Post-handoff: foreign caller still gets 404 (no oracle), creator gets 409.
    check_status(&owner_client, &foreign_client, &destination, StatusCode::OK).await;
    let (post_foreign, _) = send_mtls(
        &foreign_client,
        &destination,
        Method::POST,
        &void_path,
        None,
    )
    .await;
    assert_eq!(post_foreign, StatusCode::NOT_FOUND);
    let (post_owner, _) =
        send_mtls(&owner_client, &destination, Method::POST, &void_path, None).await;
    assert_eq!(post_owner, StatusCode::CONFLICT);

    stop.send(()).unwrap();
    server.await.unwrap();
}
