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
        Self::over(None)
    }

    /// A rig whose authority opens a journal that already holds `records`, as one written by
    /// an earlier release does. The view is given nothing yet.
    fn over(records: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("kills");
        Authority::initialize(&journal).unwrap();
        if let Some(records) = records {
            std::fs::write(&journal, records).unwrap();
        }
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
    let before = rig.view.current().unwrap();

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
    assert_eq!(*before, RevocationSet::new());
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
    // A tool is named with its backend. The authority refuses a bare tool name today, so this
    // entry comes from a journal an earlier release wrote: it is signed, the replica accepts
    // it, and the set cannot say what it revokes.
    let legacy = include_str!("fixtures/bare-tool-kill.jsonl");
    let mut rig = Rig::over(Some(legacy));
    let record: tatarus_revocation_state::revocation::Record<Kill> =
        serde_json::from_str(legacy.trim_end()).unwrap();
    assert_eq!(record.body.payload.selector.kind, Kind::Tool);
    assert_eq!(record.body.payload.selector.value, "refund.create");
    rig.view.apply_entry(&record).unwrap();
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
fn the_authority_no_longer_admits_a_kill_the_set_cannot_read() {
    let mut rig = Rig::new();
    let bare = Kill::operator(selector(Kind::Tool, "refund.create"), "operator-1", "drill");
    assert!(rig.authority.kill(bare).is_err());
    // Nothing was appended, so nothing reaches the view and minting goes on.
    rig.heartbeat();
    assert_eq!(*rig.view.current().unwrap(), RevocationSet::new());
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

fn restart(dir: &TempDir) -> ReplicaView {
    let versions = tatarus_trust::VersionGuard::open(&dir.path().join("versions")).unwrap();
    ReplicaView::new(
        Replica::retained(
            CLUSTER,
            signing_key_from_seed(&ENTRY_SEED).unwrap().public_key(),
            signing_key_from_seed(&FRESHNESS_SEED).unwrap().public_key(),
            std::sync::Arc::new(versions),
        )
        .unwrap(),
    )
}

#[test]
fn a_signed_shorter_or_rewritten_feed_cannot_clear_mints_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut authority = Rig::new().authority;
    let mut other = Rig::new().authority;
    let first = authority
        .kill(Kill::operator(
            selector(Kind::User, SCHEDULER),
            "operator-1",
            "drill",
        ))
        .unwrap();
    let prefix = authority.heartbeat(TIME).unwrap();
    let second = authority
        .kill(Kill::operator(
            selector(
                Kind::User,
                "spiffe://prod.tatarus.internal/ns/finance/sa/another",
            ),
            "operator-1",
            "drill",
        ))
        .unwrap();
    let view = restart(&dir);
    view.apply_entry(&first).unwrap();
    view.apply_entry(&second).unwrap();
    // A crash before the next heartbeat must not forget the second verified entry.
    drop(view);
    let recovered = restart(&dir);
    recovered.apply_entry(&first).unwrap();
    assert!(
        recovered
            .apply_heartbeat(&prefix, TIME, Instant::now())
            .is_err()
    );
    assert!(recovered.current().is_err());
    other.kill(first.body.payload.clone()).unwrap();
    let rewritten = other
        .kill(Kill::operator(
            selector(
                Kind::User,
                "spiffe://prod.tatarus.internal/ns/finance/sa/changed",
            ),
            "operator-1",
            "drill",
        ))
        .unwrap();
    assert_eq!(rewritten.body.previous_hash.as_ref(), Some(&first.hash));
    assert!(recovered.apply_entry(&rewritten).is_err());
    assert!(recovered.current().is_err());
    assert_eq!(recovered.head().sequence, 1);
    recovered.apply_entry(&second).unwrap();
    recovered
        .apply_heartbeat(
            &authority.heartbeat(TIME + 1).unwrap(),
            TIME + 1,
            Instant::now(),
        )
        .unwrap();
    assert_eq!(
        *recovered.current().unwrap(),
        expected([
            RevocationSelector::Subject(Subject::parse(SCHEDULER).unwrap()),
            RevocationSelector::Subject(
                Subject::parse("spiffe://prod.tatarus.internal/ns/finance/sa/another").unwrap()
            ),
        ])
    );
    let file = std::fs::read_to_string(dir.path().join("versions")).unwrap();
    assert!(!file.contains(SCHEDULER));
    assert!(!file.contains("spiffe://prod.tatarus.internal/ns/finance/sa/another"));
}

#[test]
fn an_unwritable_checkpoint_latches_closed_including_on_a_valid_old_heartbeat() {
    let dir = tempfile::tempdir().unwrap();
    let mut authority = Rig::new().authority;
    let view = restart(&dir);
    view.apply_heartbeat(&authority.heartbeat(TIME).unwrap(), TIME, Instant::now())
        .unwrap();
    let old = authority.heartbeat(TIME + 1).unwrap();
    assert!(view.is_current());
    let entry = authority
        .kill(Kill::operator(
            selector(Kind::User, SCHEDULER),
            "operator-1",
            "drill",
        ))
        .unwrap();
    let temporary = dir.path().join("versions.tmp");
    std::fs::create_dir(&temporary).unwrap();
    assert!(view.apply_entry(&entry).is_err());
    assert_eq!(view.head().sequence, 0);
    assert!(view.current().is_err());
    std::fs::remove_dir(temporary).unwrap();
    assert!(
        view.apply_heartbeat(&old, TIME + 1, Instant::now())
            .is_err()
    );
    assert!(view.current().is_err());
    drop(view);
    let recovered = restart(&dir);
    recovered.apply_entry(&entry).unwrap();
    recovered
        .apply_heartbeat(
            &authority.heartbeat(TIME + 2).unwrap(),
            TIME + 2,
            Instant::now(),
        )
        .unwrap();
    assert_eq!(
        *recovered.current().unwrap(),
        expected([RevocationSelector::Subject(
            Subject::parse(SCHEDULER).unwrap()
        ),])
    );
}
