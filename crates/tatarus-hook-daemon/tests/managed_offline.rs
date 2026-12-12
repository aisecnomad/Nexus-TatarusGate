//! Kernel identity, real signed workstation profile and the middleware hook entry point.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::time::Duration;

use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Sha256Digest, SpiffeId, Txn, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, dsse, sha256};
use tatarus_hook_daemon::{
    BundleState, SessionConfig, SessionState,
    managed::{ManagedEngine, OfflineDaemon, Registration, Workstation},
};
use tatarus_middleware::{
    Authority, Decision, HookPeer, Peer,
    hooks::{Agent, Event, Stage},
    offline::{
        Action, LocalEngine, LocalOperation, OfflineReceipt, PAYLOAD_TYPE, Profile, State,
        VerifiedProfile,
    },
};
use tokio::net::UnixStream;

struct Site {
    profile: VerifiedProfile,
    state: State,
    bundle: BundleState,
    session: SessionState,
    tree: Txn,
    skill: Sha256Digest,
    agent: Agent,
    clock_ok: bool,
    persisted: bool,
    network: bool,
    receipts: Mutex<Vec<(Decision, Option<Txn>)>>,
}

impl LocalEngine for Site {
    fn resolve(&self, _: Peer, event: &Event) -> Option<LocalOperation> {
        (event.tool == "Edit").then(|| LocalOperation {
            tree: Txn::from_random([8; 16]),
            pin: sha256(b"approved edit"),
            action: Action::LocalEdit,
            confined: true,
            network: self.network,
            credentialed: false,
        })
    }
    fn screen(&self, _: &Event, _: &LocalOperation) -> Decision {
        Decision::Allow
    }
    fn record(&self, receipt: OfflineReceipt<'_>) -> bool {
        assert!(receipt.offline_tainted);
        if !self.persisted {
            return false;
        }
        self.receipts
            .lock()
            .unwrap()
            .push((receipt.decision, receipt.tree.cloned()));
        true
    }
}

impl ManagedEngine for Site {
    fn advance_clock(&self, state: &State, now: UnixMillis) -> bool {
        self.clock_ok && now >= state.watermark
    }
}

impl Workstation for Site {
    fn enrolled(&self, peer: Peer) -> bool {
        self.session.config().allowed_uids().contains(&peer.uid())
    }
    fn lookup(&self, caller: HookPeer, _: &Event) -> Option<Registration<'_>> {
        assert_eq!(caller.pid(), std::process::id());
        Some(Registration {
            agent: self.agent,
            host_session: "trusted",
            workspace: "/project",
            tree: &self.tree,
            skill: &self.skill,
            session: &self.session,
            bundle: &self.bundle,
            state: &self.state,
            profile: &self.profile,
        })
    }
    fn now(&self) -> UnixMillis {
        self.state.synchronized.plus(Duration::from_secs(900))
    }
}

fn fixture(uid: u32) -> OfflineDaemon<Site> {
    let start = UnixMillis::from_secs(10000);
    let state = State {
        device: SpiffeId::parse("spiffe://example.org/ns/shop/sa/workstation").unwrap(),
        bundle: sha256(b"policy"),
        version: 5,
        synchronized: start,
        watermark: start,
    };
    let a = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let b = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let profile = Profile {
        device: state.device.clone(),
        bundle: state.bundle,
        version: state.version,
        synchronized: start,
        expires: start.plus(Duration::from_secs(3600)),
        pins: BTreeSet::from([sha256(b"approved edit")]),
    };
    let bytes = canonical_bytes_of(&profile).unwrap();
    let envelope = dsse::sign(PAYLOAD_TYPE, &bytes, &[&a, &b]).unwrap();
    let profile = VerifiedProfile::verify(&envelope, [&a.public_key(), &b.public_key()]).unwrap();
    let mut session = SessionState::new(
        SessionConfig::new(state.device.clone(), vec![uid], true),
        start,
    );
    let skill = sha256(b"loaded skill");
    session.set_skill_digest(skill);
    let mut bundle = BundleState::new(10_000);
    bundle.record_pull(state.bundle, start);
    OfflineDaemon(Site {
        profile,
        state,
        session,
        bundle,
        skill,
        tree: Txn::from_random([8; 16]),
        agent: Agent::CodexCli,
        clock_ok: true,
        persisted: true,
        network: false,
        receipts: Mutex::new(Vec::new()),
    })
}

fn event() -> Event {
    Event {
        agent: Agent::CodexCli,
        session: "trusted".into(),
        cwd: "/project".into(),
        tool: "Edit".into(),
        call: "call1".into(),
        input: serde_json::json!({"file":"note"}),
        stage: Stage::Before,
    }
}

#[tokio::test]
async fn kernel_peer_signed_profile_and_live_tree_must_agree_before_an_allow_receipt() {
    let (socket, _other) = UnixStream::pair().unwrap();
    let peer = HookPeer::from_stream(&socket).unwrap();
    let mut daemon = fixture(peer.account().uid());
    let mut call = event();
    for agent in [Agent::CodexCli, Agent::ClaudeCode] {
        daemon.0.agent = agent;
        call.agent = agent;
        for stage in [Stage::Before, Stage::After(serde_json::json!({"ok":true}))] {
            call.stage = stage;
            assert_eq!(
                daemon.authenticated_hook(peer, &call).await,
                Decision::Allow
            );
            assert_eq!(
                daemon.0.receipts.lock().unwrap().pop(),
                Some((Decision::Allow, Some(daemon.0.tree.clone())))
            );
        }
    }
    for change in [
        (|d: &mut Site, _: &mut Event| d.tree = Txn::from_random([9; 16]))
            as fn(&mut Site, &mut Event),
        |d, _| d.session.end(),
        |d, _| d.skill = sha256(b"another skill"),
        |d, _| d.state.version = 6,
        |d, _| {
            d.bundle.record_pull(
                d.state.bundle,
                d.state.synchronized.plus(Duration::from_millis(1)),
            )
        },
        |d, _| d.network = true,
        |_, e| e.session = "other".into(),
        |_, e| e.cwd = "/another".into(),
        |_, e| e.agent = Agent::ClaudeCode,
        |_, e| e.tool = "Unknown".into(),
    ] {
        let mut daemon = fixture(peer.account().uid());
        let mut call = event();
        change(&mut daemon.0, &mut call);
        assert_eq!(daemon.authenticated_hook(peer, &call).await, Decision::Deny);
        let logged = daemon.0.receipts.lock().unwrap();
        assert_eq!(logged.len(), 1);
        assert!(logged.iter().all(|(d, _)| *d == Decision::Deny));
    }
    let mut daemon = fixture(peer.account().uid());
    daemon.0.clock_ok = false;
    assert_eq!(
        daemon.authenticated_hook(peer, &event()).await,
        Decision::Outage
    );
    daemon.0.clock_ok = true;
    daemon.0.persisted = false;
    assert_eq!(
        daemon.authenticated_hook(peer, &event()).await,
        Decision::Outage
    );
    assert_eq!(daemon.0.receipts.lock().unwrap().len(), 1);
    let other = fixture(peer.account().uid().wrapping_add(1));
    assert_eq!(
        other.authenticated_hook(peer, &event()).await,
        Decision::Deny
    );
}
