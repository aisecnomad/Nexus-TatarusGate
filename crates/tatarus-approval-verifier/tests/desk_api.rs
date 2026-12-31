//! The desk behind mutual TLS, and the Verifier reaching it as a remote desk.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::{RP_ID, TICKET_ID, TestWorld, Transport, group_hold_wire, loopback, sign_challenge};
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use tatarus_approval::RelyingParty;
use tatarus_approval_verifier::wire::{
    AssertionSubmission, Decision, PaymentIntake, PaymentTicketIntake, TicketIntake,
};
use tatarus_approval_verifier::{
    BoxFuture, DeskApi, DeskError, DeskLimits, LocalDesk, Notice, Notifier, NotifyError,
    OutcomeKind, RemoteDesk, TicketDesk,
};
use tatarus_core::{RuleId, TicketId, TrustDomain};
use tatarus_crypto::Secret;
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, ServerLimits, ServerTlsPolicy, serve,
    server_config,
};
use tokio::sync::oneshot;

const RULE: &str = "finance::transfer_approval";

/// Remembers every notice, and can be told to fail.
#[derive(Default)]
struct RecordingNotifier {
    notices: Mutex<Vec<Notice>>,
    fail: Mutex<bool>,
}

impl Notifier for RecordingNotifier {
    fn notify(&self, notices: &[Notice]) -> BoxFuture<'_, Result<(), NotifyError>> {
        let fail = *self.fail.lock().unwrap();
        if !fail {
            self.notices.lock().unwrap().extend_from_slice(notices);
        }
        Box::pin(async move {
            if fail {
                Err(NotifyError::Transport("down".to_owned()))
            } else {
                Ok(())
            }
        })
    }
}

struct Served {
    desk: Arc<LocalDesk>,
    notifier: Arc<RecordingNotifier>,
    destination: Destination,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<tatarus_net::ShutdownReport>,
}

async fn serve_desk(world: &TestWorld, transport: &Transport) -> Served {
    let desk = Arc::new(LocalDesk::new(
        world.registry_with(|_| {}),
        RelyingParty::new(common::ORIGIN, RP_ID).unwrap(),
        Secret::new(&[7; 32]),
        transport.clock.clone(),
        DeskLimits::default(),
    ));
    let notifier = Arc::new(RecordingNotifier::default());
    let api = Arc::new(DeskApi::new(
        desk.clone(),
        notifier.clone(),
        BTreeSet::from([transport.spiffe("engine")]),
        BTreeSet::from([transport.spiffe("approval-verifier")]),
    ));
    let tls = server_config(
        transport.source("approval-desk"),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([TrustDomain::parse(common::DOMAIN).unwrap()]),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let (listener, port) = loopback().await;
    let (stop, stopped) = oneshot::channel::<()>();
    let handler = move |request, peer: Arc<tatarus_net::PeerIdentity>| {
        let api = api.clone();
        async move { api.handle(request, &peer).await }
    };
    let task = tokio::spawn(serve(
        listener,
        tls,
        ServerLimits::default(),
        handler,
        async {
            stopped.await.ok();
        },
    ));
    Served {
        desk,
        notifier,
        destination: Destination {
            address: Address::new("127.0.0.1", port).unwrap(),
            expected: ExpectedServer::Exact(transport.spiffe("approval-desk")),
        },
        stop,
        task,
    }
}

fn post_json(path: &str, body: &impl serde::Serialize) -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(Full::new(Bytes::from(serde_json::to_vec(body).unwrap())))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_engine_registers_a_ticket_and_the_verifier_runs_the_ceremony_through_the_remote_desk()
{
    let world = TestWorld::new();
    let transport = Transport::new();
    let served = serve_desk(&world, &transport).await;

    // The Engine's identity may register; the Verifier's may not.
    let engine = Client::new(transport.source("engine"));
    let verifier = Client::new(transport.source("approval-verifier"));
    let intake = world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );
    let refused = verifier
        .send(
            &served.destination,
            post_json("/v1/tickets", &intake),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(served.desk.held(), 0);

    let response = engine
        .send(
            &served.destination,
            post_json("/v1/tickets", &intake),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let receipt: tatarus_approval_verifier::IntakeReceipt =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(receipt.notified);
    assert_eq!(
        served.notifier.notices.lock().unwrap().len(),
        receipt.recipients.len()
    );

    // The Verifier, through the remote desk port.
    let remote = RemoteDesk::new(
        verifier.clone(),
        served.destination.clone(),
        Duration::from_secs(5),
    );
    let ticket = TicketId::parse(TICKET_ID).unwrap();
    let page = remote.page(&ticket).await.unwrap();
    assert_eq!(page.h, receipt.h);
    assert_eq!(page.tool, "transfer_funds");
    let challenge = remote
        .challenge(&ticket, &RuleId::parse(RULE).unwrap(), Decision::Approve)
        .await
        .unwrap();
    assert_eq!(challenge.rp_id, RP_ID);
    transport.clock.advance(Duration::from_secs(5));
    let rp = RelyingParty::new(common::ORIGIN, RP_ID).unwrap();
    let built = sign_challenge(
        &rp,
        world.key_of("person:alice"),
        &challenge.challenge_id,
        &page.h,
        1,
    );
    let outcome = remote
        .submit(
            &ticket,
            AssertionSubmission {
                rule: RULE.to_owned(),
                decision: Decision::Approve,
                challenge_id: challenge.challenge_id,
                credential_id: world.credential_of("person:alice"),
                authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
                client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
                signature: tatarus_crypto::b64url_encode(&built.signature_der),
                entry_code: Some(receipt.notice.code.clone()),
                spc_used: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);

    // The Engine reads the state; the Verifier's identity may not.
    let status = engine
        .send(
            &served.destination,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/tickets/{TICKET_ID}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(status.status(), StatusCode::OK);
    let status: tatarus_approval_verifier::TicketStatus =
        serde_json::from_slice(&status.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(status.state, tatarus_approval_verifier::StateWire::Approved);
    assert_eq!(status.approvals[0].person, "person:alice");
    let forbidden = verifier
        .send(
            &served.destination,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/tickets/{TICKET_ID}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Refusals come back as refusals: an unknown ticket, a stale challenge.
    let unknown = TicketId::parse("apr-43434343-4343-4343-8343-434343434343").unwrap();
    assert!(matches!(
        remote.page(&unknown).await,
        Err(DeskError::UnknownTicket)
    ));
    let closed = remote
        .challenge(&ticket, &RuleId::parse(RULE).unwrap(), Decision::Approve)
        .await
        .unwrap_err();
    assert!(matches!(closed, DeskError::Remote { status: 409, .. }));
    assert_eq!(closed.code(), "ticket_closed");

    served.stop.send(()).ok();
    served.task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notice_that_cannot_be_delivered_drops_the_ticket() {
    let world = TestWorld::new();
    let transport = Transport::new();
    let served = serve_desk(&world, &transport).await;
    *served.notifier.fail.lock().unwrap() = true;
    let engine = Client::new(transport.source("engine"));
    let intake = world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );
    let response = engine
        .send(
            &served.destination,
            post_json("/v1/tickets", &intake),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(served.desk.held(), 0);
    served.stop.send(()).ok();
    served.task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remote_desk_that_is_not_the_pinned_identity_or_is_down_is_unavailable() {
    let world = TestWorld::new();
    let transport = Transport::new();
    let served = serve_desk(&world, &transport).await;
    let verifier = Client::new(transport.source("approval-verifier"));
    let wrong_identity = Destination {
        expected: ExpectedServer::Exact(transport.spiffe("someone-else")),
        ..served.destination.clone()
    };
    let remote = RemoteDesk::new(verifier.clone(), wrong_identity, Duration::from_secs(5));
    let ticket = TicketId::parse(TICKET_ID).unwrap();
    assert!(matches!(
        remote.page(&ticket).await,
        Err(DeskError::Unavailable)
    ));
    served.stop.send(()).ok();
    served.task.await.unwrap();
    let down = RemoteDesk::new(verifier, served.destination, Duration::from_secs(2));
    assert!(matches!(
        down.page(&ticket).await,
        Err(DeskError::Unavailable)
    ));
}

struct WaitingNotifier(tokio::sync::Notify);

impl Notifier for WaitingNotifier {
    fn notify(&self, _: &[Notice]) -> BoxFuture<'_, Result<(), NotifyError>> {
        self.0.notify_one();
        Box::pin(std::future::pending())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_delivered_notice_can_publish_a_ticket() {
    let world = TestWorld::new();
    let transport = Transport::new();
    let served = serve_desk(&world, &transport).await;
    // Obtain a real, TLS-verified caller for the API. Poll the handler directly
    // so cancellation between reservation and delivery is deterministic.
    let response = Client::new(transport.source("engine"))
        .send(
            &served.destination,
            Request::get("/").body(Full::new(Bytes::new())).unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    let peer = tatarus_net::server_identity(&response).unwrap();
    let make_api = |notifier: Arc<dyn Notifier>| {
        DeskApi::new(
            served.desk.clone(),
            notifier,
            BTreeSet::from([peer.spiffe_id().clone()]),
            BTreeSet::new(),
        )
    };
    let intake = world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );
    let request = || post_json("/v1/tickets", &intake);
    let ticket = TicketId::parse(TICKET_ID).unwrap();
    let waiting = Arc::new(WaitingNotifier(tokio::sync::Notify::new()));
    let api = make_api(waiting.clone());
    let mut pending = Box::pin(api.handle(request(), peer));
    tokio::select! {
        _ = waiting.0.notified() => {},
        _ = &mut pending => panic!("ticket published before delivery"),
    }
    // An undelivered intake must remain indistinguishable from an unknown ID.
    let lookup = Request::get(format!("/v1/tickets/{TICKET_ID}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        api.handle(lookup, peer).await.status(),
        StatusCode::NOT_FOUND
    );
    assert!(served.desk.status(&ticket).is_none());
    assert!(matches!(
        served.desk.page(&ticket).await,
        Err(DeskError::UnknownTicket)
    ));
    assert!(matches!(
        served
            .desk
            .challenge(&ticket, &RuleId::parse(RULE).unwrap(), Decision::Approve)
            .await,
        Err(DeskError::UnknownTicket)
    ));
    assert!(served.desk.take(&ticket).is_none());
    let retry = make_api(served.notifier.clone());
    assert_eq!(
        retry.handle(request(), peer).await.status(),
        StatusCode::CONFLICT
    );
    assert!(served.notifier.notices.lock().unwrap().is_empty());
    drop(pending);
    assert_eq!(served.desk.held(), 0);
    let no_channel = make_api(Arc::new(tatarus_approval_verifier::RedactedLogNotifier));
    assert_eq!(
        no_channel.handle(request(), peer).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(served.desk.status(&ticket).is_none());

    let overlap = DeskApi::new(
        served.desk.clone(),
        served.notifier.clone(),
        BTreeSet::from([peer.spiffe_id().clone()]),
        BTreeSet::from([peer.spiffe_id().clone()]),
    );
    assert_eq!(
        overlap.handle(request(), peer).await.status(),
        StatusCode::FORBIDDEN
    );
    assert!(served.notifier.notices.lock().unwrap().is_empty());
    assert_eq!(
        retry.handle(request(), peer).await.status(),
        StatusCode::CREATED
    );
    assert!(served.desk.page(&ticket).await.is_ok());
    drop(response);
    served.stop.send(()).ok();
    served.task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_ticket_is_taken_in_through_the_api_only_after_its_notice_is_delivered() {
    let world = TestWorld::new();
    let transport = Transport::new();
    let served = serve_desk(&world, &transport).await;
    let engine = Client::new(transport.source("engine"));
    let verifier = Client::new(transport.source("approval-verifier"));
    let timeout = Duration::from_secs(5);
    let ticket = TicketId::parse(TICKET_ID).unwrap();
    let body = PaymentTicketIntake {
        ticket: world.intake(
            TICKET_ID,
            vec![group_hold_wire(
                RULE,
                "finance-approvers",
                "finance-oncall",
                1,
            )],
            true,
        ),
        payment: PaymentIntake {
            instrument: "Treasury card ending 4242".to_owned(),
            credential_ids: vec![world.credential_of("person:alice")],
        },
    };

    // The page's identity may not register a ticket of either kind.
    let refused = verifier
        .send(
            &served.destination,
            post_json("/v1/payment-tickets", &body),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(served.desk.held(), 0);

    // A notice that cannot be delivered publishes nothing, and frees the id.
    *served.notifier.fail.lock().unwrap() = true;
    let failed = engine
        .send(
            &served.destination,
            post_json("/v1/payment-tickets", &body),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(served.desk.held(), 0);
    assert!(served.desk.status(&ticket).is_none());
    *served.notifier.fail.lock().unwrap() = false;

    // The same document is taken in once the notice goes out.
    let taken = engine
        .send(
            &served.destination,
            post_json("/v1/payment-tickets", &body),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(taken.status(), StatusCode::CREATED);
    let receipt: tatarus_approval_verifier::IntakeReceipt =
        serde_json::from_slice(&taken.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(receipt.notified);
    assert_eq!(
        served.notifier.notices.lock().unwrap().len(),
        receipt.recipients.len()
    );
    assert!(served.desk.status(&ticket).unwrap().spc_used);
    let page = served.desk.page(&ticket).await.unwrap();
    assert!(page.payment.is_some());

    // The id is now held.
    let again = engine
        .send(
            &served.destination,
            post_json("/v1/payment-tickets", &body),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::CONFLICT);

    // The two documents do not pass for each other's routes.
    let mut other = body.clone();
    other.ticket.ticket_id = "apr-43434343-4343-4343-8343-434343434343".to_owned();
    let smuggled = engine
        .send(
            &served.destination,
            post_json("/v1/tickets", &other),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(smuggled.status(), StatusCode::BAD_REQUEST);
    let bare = engine
        .send(
            &served.destination,
            post_json("/v1/payment-tickets", &other.ticket),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(bare.status(), StatusCode::BAD_REQUEST);

    // A credential that does not parse is malformed, and takes nothing in.
    other.payment.credential_ids = vec!["not a credential".to_owned()];
    let malformed = engine
        .send(
            &served.destination,
            post_json("/v1/payment-tickets", &other),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
    assert_eq!(served.desk.held(), 1);

    served.stop.send(()).ok();
    served.task.await.unwrap();
}

#[test]
fn v1_intake_without_scopes_is_refused_not_dual_accepted() {
    let world = TestWorld::new();
    let intake = world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );
    let mut document = serde_json::to_value(&intake).unwrap();
    document["subject"]
        .as_object_mut()
        .unwrap()
        .remove("scopes");
    assert!(serde_json::from_value::<TicketIntake>(document).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn intake_caller_voids_only_pending_tickets_and_never_mutates_terminal_or_handed_off_tickets()
{
    struct AcceptHandoff;
    impl tatarus_approval_verifier::ApprovalHandoff for AcceptHandoff {
        fn accept(
            &self,
            _ticket: tatarus_approval::Ticket,
        ) -> Result<(), tatarus_approval_verifier::HandoffRefused> {
            Ok(())
        }
    }

    let world = TestWorld::new();
    let transport = Transport::new();
    let served = serve_desk(&world, &transport).await;
    let engine = Client::new(transport.source("engine"));
    let verifier = Client::new(transport.source("approval-verifier"));
    let remote = RemoteDesk::new(
        verifier.clone(),
        served.destination.clone(),
        Duration::from_secs(5),
    );
    let timeout = Duration::from_secs(5);
    let rp = RelyingParty::new(common::ORIGIN, RP_ID).unwrap();

    let empty_post = |path: &str| {
        Request::builder()
            .method(Method::POST)
            .uri(path)
            .body(Full::new(Bytes::new()))
            .unwrap()
    };

    // 1. Register a pending ticket and test auth, query rejection, non-empty
    //    body rejection, unknown ID, voiding, idempotency, and ceremony refusal.
    let intake = world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );
    let created = engine
        .send(
            &served.destination,
            post_json("/v1/tickets", &intake),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let void_path = format!("/v1/tickets/{TICKET_ID}/void");

    // Ceremony caller cannot void tickets.
    let forbidden = verifier
        .send(&served.destination, empty_post(&void_path), timeout)
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Query string on void route is refused.
    let query_refused = engine
        .send(
            &served.destination,
            empty_post(&format!("{void_path}?force=1")),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(query_refused.status(), StatusCode::NOT_FOUND);

    // Non-empty body is refused with 413 Payload Too Large.
    let non_empty = engine
        .send(
            &served.destination,
            post_json(&void_path, &serde_json::json!({"reason": "stale"})),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(non_empty.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Unknown ticket returns 404.
    let unknown = engine
        .send(
            &served.destination,
            empty_post("/v1/tickets/apr-43434343-4343-4343-8343-434343434343/void"),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    // Intake caller voids the pending ticket cleanly and idempotently.
    let voided = engine
        .send(&served.destination, empty_post(&void_path), timeout)
        .await
        .unwrap();
    assert_eq!(voided.status(), StatusCode::OK);
    let void_status: tatarus_approval_verifier::TicketStatus =
        serde_json::from_slice(&voided.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        void_status.state,
        tatarus_approval_verifier::StateWire::Void
    );

    let voided_again = engine
        .send(&served.destination, empty_post(&void_path), timeout)
        .await
        .unwrap();
    assert_eq!(voided_again.status(), StatusCode::OK);
    let void_status_again: tatarus_approval_verifier::TicketStatus =
        serde_json::from_slice(&voided_again.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(
        void_status_again.state,
        tatarus_approval_verifier::StateWire::Void
    );

    // A voided ticket reports Void on the page and refuses new signing challenges.
    let ticket_id = TicketId::parse(TICKET_ID).unwrap();
    assert_eq!(
        remote.page(&ticket_id).await.unwrap().state,
        tatarus_approval_verifier::StateWire::Void
    );
    let closed = remote
        .challenge(&ticket_id, &RuleId::parse(RULE).unwrap(), Decision::Approve)
        .await
        .unwrap_err();
    assert!(matches!(closed, DeskError::Remote { status: 409, .. }));
    assert_eq!(closed.code(), "ticket_closed");

    // 2. Approved ticket cannot be voided (409 ticket_not_pending) and stays Approved.
    let approved_raw = "apr-22222222-2222-4222-8222-222222222222";
    let approved_intake = world.intake(
        approved_raw,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );
    let resp = engine
        .send(
            &served.destination,
            post_json("/v1/tickets", &approved_intake),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let receipt: tatarus_approval_verifier::IntakeReceipt =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let approved_id = TicketId::parse(approved_raw).unwrap();
    let challenge = remote
        .challenge(
            &approved_id,
            &RuleId::parse(RULE).unwrap(),
            Decision::Approve,
        )
        .await
        .unwrap();
    transport.clock.advance(Duration::from_secs(5));
    let built = sign_challenge(
        &rp,
        world.key_of("person:alice"),
        &challenge.challenge_id,
        &receipt.h,
        1,
    );
    let outcome = remote
        .submit(
            &approved_id,
            AssertionSubmission {
                rule: RULE.to_owned(),
                decision: Decision::Approve,
                challenge_id: challenge.challenge_id,
                credential_id: world.credential_of("person:alice"),
                authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
                client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
                signature: tatarus_crypto::b64url_encode(&built.signature_der),
                entry_code: Some(receipt.notice.code),
                spc_used: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);

    let conflict_approved = engine
        .send(
            &served.destination,
            empty_post(&format!("/v1/tickets/{approved_raw}/void")),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(conflict_approved.status(), StatusCode::CONFLICT);
    assert_eq!(
        served.desk.status(&approved_id).unwrap().state,
        tatarus_approval_verifier::StateWire::Approved
    );

    // 3. Denied ticket cannot be voided (409 ticket_not_pending) and stays Denied.
    let denied_raw = "apr-33333333-3333-4333-8333-333333333333";
    let denied_intake = world.intake(
        denied_raw,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );
    let resp = engine
        .send(
            &served.destination,
            post_json("/v1/tickets", &denied_intake),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let receipt: tatarus_approval_verifier::IntakeReceipt =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let denied_id = TicketId::parse(denied_raw).unwrap();
    let challenge = remote
        .challenge(&denied_id, &RuleId::parse(RULE).unwrap(), Decision::Deny)
        .await
        .unwrap();
    transport.clock.advance(Duration::from_secs(5));
    let built = common::sign_decision(
        tatarus_approval::SignedDecision::Deny,
        &rp,
        world.key_of("person:alice"),
        &challenge.challenge_id,
        &receipt.h,
        2,
    );
    let outcome = remote
        .submit(
            &denied_id,
            AssertionSubmission {
                rule: RULE.to_owned(),
                decision: Decision::Deny,
                challenge_id: challenge.challenge_id,
                credential_id: world.credential_of("person:alice"),
                authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
                client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
                signature: tatarus_crypto::b64url_encode(&built.signature_der),
                entry_code: None,
                spc_used: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Denied);

    let conflict_denied = engine
        .send(
            &served.destination,
            empty_post(&format!("/v1/tickets/{denied_raw}/void")),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(conflict_denied.status(), StatusCode::CONFLICT);
    assert_eq!(
        served.desk.status(&denied_id).unwrap().state,
        tatarus_approval_verifier::StateWire::Denied
    );

    // 4. Handed-off ticket refuses voiding with NotPending.
    let handoff_desk = Arc::new(LocalDesk::new(
        world.registry_with(|_| {}),
        rp.clone(),
        Secret::new(&[9; 32]),
        transport.clock.clone(),
        DeskLimits::default(),
    ));
    let handoff_api = DeskApi::new(
        handoff_desk.clone(),
        Arc::new(RecordingNotifier::default()),
        BTreeSet::from([transport.spiffe("engine")]),
        BTreeSet::from([transport.spiffe("approval-verifier")]),
    );
    assert!(handoff_api.attach_handoff(Arc::new(AcceptHandoff)));
    let handed_raw = "apr-44444444-4444-4444-8444-444444444444";
    let handed_intake = world.intake(
        handed_raw,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );
    let (handed_receipt, _) = handoff_desk.intake(handed_intake).unwrap();
    let handed_id = TicketId::parse(handed_raw).unwrap();
    let challenge = handoff_desk
        .challenge(&handed_id, &RuleId::parse(RULE).unwrap(), Decision::Approve)
        .await
        .unwrap();
    transport.clock.advance(Duration::from_secs(5));
    let built = sign_challenge(
        &rp,
        world.key_of("person:alice"),
        &challenge.challenge_id,
        &handed_receipt.h,
        3,
    );
    let outcome = handoff_desk
        .submit(
            &handed_id,
            AssertionSubmission {
                rule: RULE.to_owned(),
                decision: Decision::Approve,
                challenge_id: challenge.challenge_id,
                credential_id: world.credential_of("person:alice"),
                authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
                client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
                signature: tatarus_crypto::b64url_encode(&built.signature_der),
                entry_code: Some(handed_receipt.notice.code),
                spc_used: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);
    assert_eq!(
        handoff_desk.void_pending(&handed_id),
        Err(tatarus_approval_verifier::VoidTicketError::NotPending)
    );

    // 5. Expired pending ticket refuses voiding with 409 ticket_not_pending.
    let expired_raw = "apr-55555555-5555-4555-8555-555555555555";
    let expired_intake = world.intake(
        expired_raw,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );
    let resp = engine
        .send(
            &served.destination,
            post_json("/v1/tickets", &expired_intake),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let expired_id = TicketId::parse(expired_raw).unwrap();
    transport.clock.advance(Duration::from_secs(20 * 60));
    let conflict_expired = engine
        .send(
            &served.destination,
            empty_post(&format!("/v1/tickets/{expired_raw}/void")),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(conflict_expired.status(), StatusCode::CONFLICT);
    assert_eq!(
        served.desk.status(&expired_id).unwrap().state,
        tatarus_approval_verifier::StateWire::Expired
    );

    served.stop.send(()).ok();
    served.task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desk_api_rejects_query_strings_non_canonical_paths_and_get_bodies() {
    let world = TestWorld::new();
    let transport = Transport::new();
    let served = serve_desk(&world, &transport).await;
    let engine = Client::new(transport.source("engine"));
    let verifier = Client::new(transport.source("approval-verifier"));
    let timeout = Duration::from_secs(5);

    let intake = world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );

    // Query strings and non-canonical slashes on POST /v1/tickets are refused.
    for bad_path in [
        "/v1/tickets?x=1",
        "//v1/tickets",
        "/v1//tickets",
        "/v1/tickets/",
    ] {
        let resp = engine
            .send(&served.destination, post_json(bad_path, &intake), timeout)
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "non-canonical path {bad_path} must be refused"
        );
    }
    assert_eq!(served.desk.held(), 0);

    // Register a valid ticket for GET checks.
    let created = engine
        .send(
            &served.destination,
            post_json("/v1/tickets", &intake),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);

    let get_with_body = |path: &str, body: &'static [u8]| {
        Request::builder()
            .method(Method::GET)
            .uri(path)
            .body(Full::new(Bytes::from_static(body)))
            .unwrap()
    };

    // Query strings and double/trailing slashes on GET routes are refused.
    for bad_path in [
        format!("/v1/tickets/{TICKET_ID}?raw=1"),
        format!("//v1/tickets/{TICKET_ID}"),
        format!("/v1/tickets/{TICKET_ID}/"),
    ] {
        let resp = engine
            .send(&served.destination, get_with_body(&bad_path, b""), timeout)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{bad_path}");
    }
    for bad_path in [
        format!("/v1/tickets/{TICKET_ID}/page?x=1"),
        format!("/v1/tickets/{TICKET_ID}//page"),
        format!("/v1/tickets/{TICKET_ID}/page/"),
    ] {
        let resp = verifier
            .send(&served.destination, get_with_body(&bad_path, b""), timeout)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{bad_path}");
    }

    // Non-empty bodies on GET /v1/tickets/{id} and GET /v1/tickets/{id}/page are refused 413.
    let smuggled_status = engine
        .send(
            &served.destination,
            get_with_body(&format!("/v1/tickets/{TICKET_ID}"), b"smuggled"),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(smuggled_status.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let smuggled_page = verifier
        .send(
            &served.destination,
            get_with_body(&format!("/v1/tickets/{TICKET_ID}/page"), b"smuggled"),
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(smuggled_page.status(), StatusCode::PAYLOAD_TOO_LARGE);

    served.stop.send(()).ok();
    served.task.await.unwrap();
}
