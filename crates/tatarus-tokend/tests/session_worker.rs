//! Exercise provider checks through the same mTLS endpoint that mints user roots.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{T0, World, refusal, root_body};
use http::StatusCode;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use tatarus_core::{Reason, Subject, UserHandle};
use tatarus_crypto::sha256;
use tatarus_token_service::{
    IntrospectionReply, Introspector, NoAnswer, SessionKey, TreeEnding, TreeRevocationSink,
    service::SessionSinkUnavailable,
};
use tatarus_tokend::wire::{EXCHANGE_PATH, ROOT_PATH, RootBody, SessionBody, TokenResponse};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

struct Provider {
    calls: UnboundedSender<u64>,
    replies: Mutex<mpsc::Receiver<Result<bool, NoAnswer>>>,
}
impl Introspector for Provider {
    fn introspect(&self, _: &SessionKey) -> Result<IntrospectionReply, NoAnswer> {
        Err(NoAnswer)
    }
    fn introspect_generation(
        &self,
        key: &SessionKey,
        generation: u64,
    ) -> Result<IntrospectionReply, NoAnswer> {
        assert_eq!(key.as_str(), "session-1");
        self.calls.send(generation).map_err(|_| NoAnswer)?;
        let active = self
            .replies
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| NoAnswer)??;
        Ok(IntrospectionReply {
            status: 200,
            content_type: Some("application/json".into()),
            body: format!(r#"{{"active":{active}}}"#).into_bytes(),
        })
    }
}

struct Sink(UnboundedSender<TreeEnding>, std::sync::atomic::AtomicBool);
impl TreeRevocationSink for Sink {
    fn end_trees(&self, ending: &TreeEnding) -> Result<(), SessionSinkUnavailable> {
        self.0.send(ending.clone()).unwrap();
        if self.1.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(())
        } else {
            Err(SessionSinkUnavailable)
        }
    }
}

fn user_root(pod: u32) -> RootBody {
    let mut body = root_body(sha256(b"planner"), pod);
    body.sub = Subject::User(UserHandle::parse("usr_0123456789abcdef").unwrap());
    body.session_started_at = Some(T0);
    body.session_ends_at = Some(T0.plus(Duration::from_secs(3600)));
    body.session = Some(SessionBody {
        key: "session-1".into(),
        issuer: "keycloak-prod".into(),
        expect_issuer: "https://idp.example/realms/prod".into(),
        expect_subject: "user-1".into(),
        expect_client_id: "edge-web".into(),
        expect_sid: None,
        expect_jti: None,
    });
    body
}

#[tokio::test]
async fn an_inactive_session_stops_mints_before_the_revocation_sink_recovers() {
    let (calls, mut observed) = unbounded_channel();
    let (answers, replies) = mpsc::channel();
    let (writes, mut journal) = unbounded_channel();
    let sink = Arc::new(Sink(writes, false.into()));
    let provider = Arc::new(Provider {
        calls,
        replies: Mutex::new(replies),
    });
    let world = World::with_checks(provider.clone(), sink.clone()).await;
    let h = &world.harness;
    let (status, body) = h.post(&world.edge, ROOT_PATH, &user_root(1)).await;
    assert_eq!(status, StatusCode::OK);
    let first: TokenResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(4), observed.recv())
            .await
            .expect("serve must poll a live session"),
        Some(1)
    );
    // A second root can use the service while the first check is still pending.
    let (status, body) = h.post(&world.edge, ROOT_PATH, &user_root(2)).await;
    assert_eq!(status, StatusCode::OK);
    let second: TokenResponse = serde_json::from_slice(&body).unwrap();
    let exchange = common::exchange_body(first.access_token, None);
    let (status, _) = h.post(&world.specialist, EXCHANGE_PATH, &exchange).await;
    assert_eq!(status, StatusCode::OK);
    answers.send(Ok(false)).unwrap();
    let ending = tokio::time::timeout(Duration::from_secs(4), journal.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ending.tenant.as_str(), "finance");
    assert_eq!(ending.trees.len(), 2);
    assert!(ending.trees.contains(&first.txn));
    assert!(ending.trees.contains(&second.txn));
    let (status, body) = h.post(&world.edge, ROOT_PATH, &user_root(3)).await;
    assert!(status.is_client_error());
    assert_eq!(refusal(&body).reason, Reason::TreeExpired);
    let (status, body) = h.post(&world.specialist, EXCHANGE_PATH, &exchange).await;
    assert!(status.is_client_error());
    assert_eq!(refusal(&body).reason, Reason::TreeExpired);
    assert_eq!(h.records().len(), 3);
    sink.1.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(4), journal.recv())
            .await
            .unwrap(),
        Some(ending)
    );
}

#[tokio::test]
async fn a_late_inactive_answer_cannot_end_a_newer_token_generation() {
    let (calls, mut observed) = unbounded_channel();
    let (answers, replies) = mpsc::channel();
    let (writes, mut journal) = unbounded_channel();
    let sink = Arc::new(Sink(writes, true.into()));
    let provider = Arc::new(Provider {
        calls,
        replies: Mutex::new(replies),
    });
    let world = World::with_checks(provider, sink).await;
    let h = &world.harness;
    let mut body = user_root(1);
    body.session = None;
    let (status, reply) = h.post(&world.edge, ROOT_PATH, &body).await;
    assert!(status.is_client_error());
    assert_eq!(refusal(&reply).reason, Reason::Unauthenticated);
    assert!(h.records().is_empty());
    let (status, _) = h.post(&world.edge, ROOT_PATH, &user_root(1)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(4), observed.recv())
            .await
            .unwrap(),
        Some(1)
    );
    let mut replacement = user_root(2);
    replacement.session.as_mut().unwrap().expect_jti = Some("renewed".into());
    let (status, _) = h.post(&world.edge, ROOT_PATH, &replacement).await;
    assert_eq!(status, StatusCode::OK);
    answers.send(Ok(false)).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(4), observed.recv())
            .await
            .unwrap(),
        Some(2)
    );
    assert!(journal.try_recv().is_err());
    answers.send(Ok(false)).unwrap();
    let ending = tokio::time::timeout(Duration::from_secs(4), journal.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ending.trees.len(), 2);
    assert_eq!(h.records().len(), 2);
}

#[tokio::test]
async fn an_inactive_answer_during_the_wal_write_withholds_the_token() {
    let (calls, _observed) = unbounded_channel();
    let (answers, replies) = mpsc::channel();
    let (writes, mut journal) = unbounded_channel();
    let sink = Arc::new(Sink(writes, true.into()));
    let provider = Arc::new(Provider {
        calls,
        replies: Mutex::new(replies),
    });
    let world = World::with_checks(provider, sink).await;
    let h = &world.harness;
    let resume = Arc::new(tokio::sync::Notify::new());
    *h.log.resume.lock().unwrap() = Some(resume.clone());
    answers.send(Ok(false)).unwrap();
    let request = user_root(1);
    let ((status, body), ending) = tokio::join!(h.post(&world.edge, ROOT_PATH, &request), async {
        let ending = tokio::time::timeout(Duration::from_secs(4), journal.recv())
            .await
            .unwrap()
            .unwrap();
        resume.notify_one();
        ending
    });
    assert_eq!(ending.trees.len(), 1);
    assert_eq!(h.records().len(), 1, "the mint reached the audit log");
    assert!(
        status.is_client_error(),
        "an ended session must not receive a minted token"
    );
    assert_eq!(refusal(&body).reason, Reason::TreeExpired);
}
