//! The set the mint path consults, built from a real revocation authority's journal and
//! heartbeats and read through a real [`Replica`](tatarus_revocation_state::revocation::Replica).
//!
//! What is pinned here is the gate itself: no mint before a heartbeat for the verified head, no
//! mint between an entry and the heartbeat that covers it, a set that is exactly the kills the
//! replica accepted, and a kill that cannot be read is a refusal of everything and not a kill
//! that is dropped.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::time::Instant;

use tatarus_core::{Subject, UnixMillis};
use tatarus_revocation_state::revocation::{Authority, Kill, Kind, Replica, Selector};
use tatarus_revocation_state::signing_key_from_seed;
use tatarus_token_service::{RevocationSelector, RevocationSet};
use tatarus_tokend::{ReplicaView, RevocationSource};
use tempfile::TempDir;

const CLUSTER: &str = "cluster-a";
const TIME: u64 = 1_796_309_511_000;
const ENTRY_SEED: [u8; 32] = [47; 32];
const FRESHNESS_SEED: [u8; 32] = [83; 32];
const SCHEDULER: &str = "spiffe://prod.tatarus.internal/ns/finance/sa/scheduler";

struct Rig {
    _dir: TempDir,
    authority: Authority,
    view: ReplicaView,
    /// The next unused heartbeat time: heartbeats must be signed at increasing times.
    tick: u64,
}

fn selector(kind: Kind, value: &str) -> Selector {
    Selector {
        tenant: "finance".into(),
        kind,
        value: value.into(),
    }
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("kills");
        Authority::initialize(&journal).unwrap();
        let entry = signing_key_from_seed(&ENTRY_SEED).unwrap();
        let freshness = signing_key_from_seed(&FRESHNESS_SEED).unwrap();
        let replica = Replica::new(CLUSTER, entry.public_key(), freshness.public_key()).unwrap();
        let authority = Authority::open(&journal, CLUSTER, entry, freshness).unwrap();
        Self {
            _dir: dir,
            authority,
            view: ReplicaView::new(replica),
            tick: TIME,
        }
    }

    /// The authority signs a heartbeat for its current head and the view takes it.
    fn heartbeat(&mut self) {
        self.tick = self.tick.saturating_add(1);
        let heartbeat = self.authority.heartbeat(self.tick).unwrap();
        self.view
            .apply_heartbeat(&heartbeat, self.tick, Instant::now())
            .unwrap();
    }

    /// The authority commits `kill` and the view takes the entry.
    fn kill(&mut self, kill: Kill) {
        let record = self.authority.kill(kill).unwrap();
        self.view.apply_entry(&record).unwrap();
    }
}

fn expected(selectors: impl IntoIterator<Item = RevocationSelector>) -> RevocationSet {
    let mut set = RevocationSet::new();
    for selector in selectors {
        set.insert(selector);
    }
    set
}

#[test]
fn nothing_is_minted_before_a_heartbeat_for_the_verified_head() {
    let rig = Rig::new();
    assert!(rig.view.current().is_err(), "a list never proven current");
    assert!(!rig.view.is_current());
}

#[test]
fn a_heartbeat_for_the_head_clears_mints_against_the_list_as_it_is() {
    let mut rig = Rig::new();
    rig.heartbeat();
    assert_eq!(*rig.view.current().unwrap(), RevocationSet::new());
}

#[test]
fn an_entry_withdraws_the_proof_until_a_heartbeat_covers_it() {
    let mut rig = Rig::new();
    rig.heartbeat();
    assert!(rig.view.current().is_ok());

    rig.kill(Kill::operator(
        selector(Kind::User, SCHEDULER),
        "operator-1",
        "drill",
    ));
    // The entry is in the list, but nothing yet says that the list ends there.
    assert!(
        rig.view.current().is_err(),
        "a mint between an entry and its heartbeat"
    );

    rig.heartbeat();
    let subject = Subject::parse(SCHEDULER).unwrap();
    assert_eq!(
        *rig.view.current().unwrap(),
        expected([RevocationSelector::Subject(subject)])
    );
}

#[test]
fn a_session_cutoff_is_a_cutoff_and_not_a_revoked_user() {
    let mut rig = Rig::new();
    rig.kill(Kill::session_cutoff(
        "finance",
        SCHEDULER,
        "idp",
        "session-ended",
        TIME - 5_000,
    ));
    rig.heartbeat();
    let subject = Subject::parse(SCHEDULER).unwrap();
    assert_eq!(
        *rig.view.current().unwrap(),
        expected([RevocationSelector::SessionCutoff {
            sub: subject,
            cutoff: UnixMillis(i64::try_from(TIME - 5_000).unwrap()),
        }])
    );
}

#[test]
fn every_kind_of_kill_becomes_the_selector_of_its_kind() {
    let mut rig = Rig::new();
    for (kind, value) in [
        (Kind::Tenant, "finance"),
        (
            Kind::Workload,
            "spiffe://prod.tatarus.internal/ns/finance/sa/rogue",
        ),
        (Kind::Backend, "payments-mcp"),
        (Kind::Tool, "payments-mcp/refund.create"),
    ] {
        rig.kill(Kill::operator(selector(kind, value), "operator-1", "drill"));
    }
    rig.heartbeat();
    let set = rig.view.current().unwrap();
    assert_ne!(*set, RevocationSet::new());
    assert_eq!(set.as_ref().clone(), {
        use tatarus_core::{BackendName, Namespace, SpiffeId, ToolName};
        expected([
            RevocationSelector::TenantNamespace(Namespace::parse("finance").unwrap()),
            RevocationSelector::Workload(
                SpiffeId::parse("spiffe://prod.tatarus.internal/ns/finance/sa/rogue").unwrap(),
            ),
            RevocationSelector::Backend(BackendName::parse("payments-mcp").unwrap()),
            RevocationSelector::Tool {
                backend: BackendName::parse("payments-mcp").unwrap(),
                tool: ToolName::parse("refund.create").unwrap(),
            },
        ])
    });
}

#[test]
fn a_kill_that_cannot_be_read_refuses_every_mint_and_is_not_dropped() {
    let mut rig = Rig::new();
    // A tool is named with its backend. The replica accepts this entry, since it is a valid
    // identifier, but the set cannot say what it revokes.
    rig.kill(Kill::operator(
        selector(Kind::Tool, "refund.create"),
        "operator-1",
        "drill",
    ));
    rig.heartbeat();
    assert!(
        rig.view.current().is_err(),
        "a revocation that was ignored is one that does not happen"
    );
    // It stays so after every later heartbeat: only a restart with a reader that understands
    // the entry lifts it.
    rig.heartbeat();
    assert!(rig.view.current().is_err());
}

#[test]
fn an_entry_that_is_not_the_authoritys_adds_nothing_and_withdraws_the_proof() {
    let mut rig = Rig::new();
    rig.heartbeat();

    // Another authority, with another key, signs a kill for the same cluster.
    let dir = tempfile::tempdir().unwrap();
    let journal = dir.path().join("kills");
    Authority::initialize(&journal).unwrap();
    let mut other = Authority::open(
        &journal,
        CLUSTER,
        signing_key_from_seed(&[48; 32]).unwrap(),
        signing_key_from_seed(&[84; 32]).unwrap(),
    )
    .unwrap();
    let forged = other
        .kill(Kill::operator(
            selector(Kind::User, SCHEDULER),
            "operator-1",
            "drill",
        ))
        .unwrap();
    assert!(rig.view.apply_entry(&forged).is_err());
    // What arrived on the stream was not the authority's, so the proof that the list is current
    // is gone with it: the replica treats a refused entry as a reason to stop trusting the
    // stream until the authority's own heartbeat covers the head again.
    assert!(rig.view.current().is_err());
    rig.heartbeat();
    assert_eq!(
        *rig.view.current().unwrap(),
        RevocationSet::new(),
        "the forged entry revoked nothing"
    );
}

#[test]
fn a_heartbeat_that_is_not_the_freshness_keys_is_refused_and_proves_nothing() {
    let rig = Rig::new();
    let dir = tempfile::tempdir().unwrap();
    let journal = dir.path().join("kills");
    Authority::initialize(&journal).unwrap();
    let other = Authority::open(
        &journal,
        CLUSTER,
        signing_key_from_seed(&[48; 32]).unwrap(),
        signing_key_from_seed(&[84; 32]).unwrap(),
    )
    .unwrap();
    let forged = other.heartbeat(TIME + 1).unwrap();
    assert!(
        rig.view
            .apply_heartbeat(&forged, TIME + 1, Instant::now())
            .is_err()
    );
    assert!(
        rig.view.current().is_err(),
        "a forged heartbeat proved freshness"
    );
}

#[test]
fn a_protocol_error_discards_the_proof_at_once() {
    let mut rig = Rig::new();
    rig.heartbeat();
    assert!(rig.view.current().is_ok());
    rig.view.require_fresh_heartbeat();
    assert!(rig.view.current().is_err());
    rig.heartbeat();
    assert!(rig.view.current().is_ok());
}
