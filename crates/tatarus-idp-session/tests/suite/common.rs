//! Sessions, scripted providers and recording sinks for the session tests.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tatarus_core::{Namespace, Txn, UnixMillis, UserHandle};
use tatarus_idp_events::{IssuerName, Unavailable};
use tatarus_idp_session::{
    Expectation, IntrospectionReply, Introspector, NoAnswer, Session, SessionIdentity, SessionKey,
    TreeEnding, TreeRevocationSink,
};

/// 2027-01-15T08:00:00Z.
pub const T0: UnixMillis = UnixMillis(1_800_000_000_000);
pub const IDP: &str = "https://idp.example";
pub const SUBJECT: &str = "248289761001";
pub const CLIENT: &str = "tatarus-token-service";

pub fn at(seconds: u64) -> UnixMillis {
    T0.plus(Duration::from_secs(seconds))
}

pub fn identity(key: &str) -> SessionIdentity {
    SessionIdentity {
        key: SessionKey::parse(key).unwrap(),
        tenant: Namespace::parse("acme").unwrap(),
        user: UserHandle::from_bytes([0x11; 8]),
        issuer: IssuerName::parse("okta-prod").unwrap(),
        expect: Expectation::new(IDP, SUBJECT, CLIENT).unwrap(),
    }
}

/// A session first seen at `T0` with an edge token that expires
/// `token_life` later.
pub fn session(token_life: Duration) -> Session {
    Session::new(identity("sid-1"), T0.plus(token_life), T0)
}

pub fn txn(n: u8) -> Txn {
    Txn::from_random([n; 16])
}

pub fn reply(status: u16, body: &str) -> IntrospectionReply {
    IntrospectionReply {
        status,
        content_type: Some("application/json".to_owned()),
        body: body.as_bytes().to_vec(),
    }
}

pub fn active() -> IntrospectionReply {
    reply(
        200,
        r#"{"active":true,"sub":"248289761001","iss":"https://idp.example","client_id":"tatarus-token-service"}"#,
    )
}

pub fn inactive() -> IntrospectionReply {
    reply(200, r#"{"active":false}"#)
}

/// A provider whose answers are scripted, and which counts the calls.
#[derive(Default)]
pub struct Provider {
    pub script: Mutex<VecDeque<Result<IntrospectionReply, NoAnswer>>>,
    pub fallback_active: AtomicBool,
    pub calls: AtomicUsize,
}

impl Provider {
    /// A provider that answers `active` to every call.
    pub fn always_active() -> Self {
        let provider = Self::default();
        provider.fallback_active.store(true, Ordering::SeqCst);
        provider
    }

    pub fn then(&self, answer: Result<IntrospectionReply, NoAnswer>) {
        self.script.lock().unwrap().push_back(answer);
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Introspector for Provider {
    fn introspect(&self, _: &SessionKey) -> Result<IntrospectionReply, NoAnswer> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(answer) = self.script.lock().unwrap().pop_front() {
            return answer;
        }
        if self.fallback_active.load(Ordering::SeqCst) {
            Ok(active())
        } else {
            Err(NoAnswer)
        }
    }
}

/// Records the tree endings it is asked to write.
#[derive(Default)]
pub struct Ends {
    pub down: AtomicBool,
    pub written: Mutex<Vec<TreeEnding>>,
}

impl Ends {
    pub fn trees(&self) -> Vec<Txn> {
        self.written
            .lock()
            .unwrap()
            .iter()
            .flat_map(|ending| ending.trees.clone())
            .collect()
    }
}

impl TreeRevocationSink for Ends {
    fn end_trees(&self, ending: &TreeEnding) -> Result<(), Unavailable> {
        if self.down.load(Ordering::SeqCst) {
            return Err(Unavailable);
        }
        self.written.lock().unwrap().push(ending.clone());
        Ok(())
    }
}
