//! A node keeps its freshness watermark across a restart (`RMP-040`;
//! `CC-SWARM-019`, independent audit of the closed PRs).
//!
//! A freshness statement is a broadcast heartbeat. It names no node and carries
//! no challenge, so a captured statement stays a valid signature over its own
//! time. Before the fix the guard kept its watermark in memory only. After a
//! restart, with the host clock set back to a captured statement's time, the
//! guard accepted that statement, took its stale `revocation_seq` and reported
//! `Fresh`.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{KeyCustody, PersonId, SpiffeId, TrustDomain, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    AccessPolicy, KeyManager, RootKeyClass, SignatureAlgorithm, SigningKey, SoftwareKeyStore,
    sha256,
};
use tatarus_node_state::time::{
    FRESHNESS_BUNDLE_VERSION_KIND, FRESHNESS_REVOCATION_SEQ_KIND, FRESHNESS_TIME_KIND,
};
use tatarus_node_state::{
    AuthenticatedTimeGuard, FreshnessStatement, MAX_AUTH_TIME_SKEW, TimeError, TimeSourceKind,
    sign_freshness_statement,
};
use tatarus_revocation::Freshness;
use tatarus_trust::{
    MAX_ENTRIES, Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard,
};

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const THREE_DAYS: Duration = Duration::from_secs(3 * 24 * 60 * 60);
const THIRTY_DAYS: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const SECOND: Duration = Duration::from_secs(1);
const CLUSTER: &str = "c1";

fn t_old() -> UnixMillis {
    UnixMillis::from_secs(1_800_000_000)
}

/// Three days after `t_old`, 490 revocations later.
fn t_now() -> UnixMillis {
    t_old().plus(THREE_DAYS)
}

fn seconds_after_now(seconds: u64) -> UnixMillis {
    t_now().plus(Duration::from_secs(seconds))
}

struct Authority {
    _dir: tempfile::TempDir,
    store: SoftwareKeyStore,
    caller: SpiffeId,
    roots: TrustRoots,
}

impl Authority {
    fn new() -> Self {
        let id = |n: &str| SpiffeId::parse(&format!("spiffe://example.org/{n}")).unwrap();
        let access = AccessPolicy {
            issuer: id("issuer"),
            revocation: id("revocation"),
            freshness: id("freshness"),
            enrolment: id("enrolment"),
            ledger_checkpoint: id("ledger"),
            agent_card: id("agent-card"),
            argument_hash: id("a"),
            session_seal: id("b"),
            approval_code: id("c"),
            subject_map: id("d"),
        };
        let dir = tempfile::tempdir().unwrap();
        let store = SoftwareKeyStore::create(&dir.path().join("ks"), access.clone()).unwrap();
        let person = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let doc = TrustRootsDocument::new(
            TrustDomain::parse("example.org").unwrap(),
            1,
            KeyCustody::Evaluation,
            vec![TrustRoot {
                class: RootKeyClass::Freshness,
                key: store.root_public_key(RootKeyClass::Freshness).unwrap(),
                not_before: t_old().minus(THIRTY_DAYS),
                not_after: t_now().plus(THIRTY_DAYS),
            }],
            vec![TrustSigner {
                subject: PersonId::parse("person:a").unwrap(),
                key: person.public_key(),
                roles: [Role::PolicySigner].into(),
                not_after: t_now().plus(DAY),
            }],
        );
        let bytes = doc.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();
        Self {
            _dir: dir,
            store,
            caller: access.freshness,
            roots,
        }
    }

    fn statement(&self, at: UnixMillis, revocation_seq: u64, bundle_version: u64) -> Envelope {
        sign_freshness_statement(
            &self.store,
            &self.caller,
            &FreshnessStatement {
                cluster: CLUSTER.into(),
                revocation_seq,
                bundle_version,
                authenticated_at: at,
                time_source: "signed-freshness".into(),
            },
        )
        .unwrap()
    }
}

/// A node process: its guard over the state file at `path`. Dropping it is a
/// restart: the file lock goes and the in-memory state with it.
fn start_node(path: &Path) -> AuthenticatedTimeGuard {
    let versions = Arc::new(VersionGuard::open(path).unwrap());
    AuthenticatedTimeGuard::with_version_guard(CLUSTER, MAX_AUTH_TIME_SKEW, versions).unwrap()
}

/// A node that has accepted the statement at `t_now` with seq 500, then
/// restarted.
fn restarted_node(authority: &Authority, path: &Path) -> AuthenticatedTimeGuard {
    let mut node = start_node(path);
    let current = authority.statement(t_now(), 500, 7);
    node.accept_freshness_statement(&current, &authority.roots, t_now())
        .unwrap();
    assert_eq!(node.freshness_at(t_now().plus(SECOND)), Freshness::Fresh);
    drop(node);
    start_node(path)
}

#[test]
fn a_restarted_node_refuses_an_old_statement_under_a_rolled_back_clock() {
    let authority = Authority::new();
    let state = tempfile::tempdir().unwrap();
    let path = state.path().join("versions.json");
    let old = authority.statement(t_old(), 10, 7); // captured three days ago

    let mut node = restarted_node(&authority, &path);
    // The host clock is set back to the captured statement's time.
    let replay = node.accept_freshness_statement(&old, &authority.roots, t_old());
    assert!(
        matches!(replay, Err(TimeError::Rollback)),
        "an old statement was accepted after a restart: {replay:?}"
    );
    assert_eq!(node.last_revocation_seq(), 500);
    assert_eq!(node.last_verified_at(), None);
    assert_eq!(
        node.freshness_at(t_old().plus(SECOND)),
        Freshness::Unverified
    );
}

#[test]
fn the_last_statement_before_a_restart_is_not_taken_again() {
    let authority = Authority::new();
    let state = tempfile::tempdir().unwrap();
    let path = state.path().join("versions.json");
    let current = authority.statement(t_now(), 500, 7);

    let mut node = restarted_node(&authority, &path);
    // Its redelivery cannot be told from a replay after any length of downtime.
    let again = node.accept_freshness_statement(&current, &authority.roots, t_now().plus(SECOND));
    assert!(matches!(again, Err(TimeError::Rollback)), "{again:?}");
    assert_eq!(
        node.freshness_at(t_now().plus(SECOND)),
        Freshness::Unverified
    );

    // The next heartbeat brings the node back.
    let next = authority.statement(seconds_after_now(2), 500, 7);
    node.accept_freshness_statement(&next, &authority.roots, seconds_after_now(2))
        .unwrap();
    assert_eq!(node.freshness_at(seconds_after_now(3)), Freshness::Fresh);
    // And its redelivery in the same process is a harmless reload.
    node.accept_freshness_statement(&next, &authority.roots, seconds_after_now(3))
        .unwrap();
}

#[test]
fn a_restart_restores_the_counters_and_stays_unverified_until_a_new_statement() {
    let authority = Authority::new();
    let state = tempfile::tempdir().unwrap();
    let path = state.path().join("versions.json");

    let node = restarted_node(&authority, &path);
    assert_eq!(node.last_revocation_seq(), 500);
    assert_eq!(node.last_bundle_version(), 7);
    assert_eq!(node.last_verified_at(), None);
    assert_eq!(
        node.freshness_at(t_now().plus(SECOND)),
        Freshness::Unverified
    );
}

#[test]
fn a_lower_sequence_or_bundle_version_is_refused_after_a_restart() {
    let authority = Authority::new();
    let state = tempfile::tempdir().unwrap();
    let path = state.path().join("versions.json");
    let later = seconds_after_now(2);

    let mut node = restarted_node(&authority, &path);
    for (what, statement) in [
        ("a lower sequence", authority.statement(later, 499, 7)),
        ("a lower bundle version", authority.statement(later, 500, 6)),
    ] {
        let result = node.accept_freshness_statement(&statement, &authority.roots, later);
        assert!(
            matches!(result, Err(TimeError::Rollback)),
            "{what}: {result:?}"
        );
    }
    assert_eq!(node.freshness_at(later), Freshness::Unverified);
}

#[test]
fn a_second_statement_for_one_instant_is_refused_and_records_nothing() {
    let authority = Authority::new();
    let state = tempfile::tempdir().unwrap();
    let path = state.path().join("versions.json");

    let mut node = start_node(&path);
    let first = authority.statement(t_now(), 500, 7);
    node.accept_freshness_statement(&first, &authority.roots, t_now())
        .unwrap();
    let other = authority.statement(t_now(), 600, 8);
    let result = node.accept_freshness_statement(&other, &authority.roots, t_now());
    assert!(matches!(result, Err(TimeError::Rollback)), "{result:?}");
    assert_eq!(node.last_revocation_seq(), 500);
    drop(node);

    let versions = VersionGuard::open(&path).unwrap();
    let recorded = |kind| versions.highest(kind, CLUSTER).unwrap().unwrap().0;
    assert_eq!(recorded(FRESHNESS_REVOCATION_SEQ_KIND), 500);
    assert_eq!(recorded(FRESHNESS_BUNDLE_VERSION_KIND), 7);
    assert_eq!(
        recorded(FRESHNESS_TIME_KIND),
        u64::try_from(t_now().0).unwrap()
    );
}

#[test]
fn a_statement_that_cannot_be_recorded_does_not_move_the_ladder() {
    let authority = Authority::new();
    let state = tempfile::tempdir().unwrap();
    let directory = state.path().join("node");
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("versions.json");

    let mut node = start_node(&path);
    // The state directory goes away, so nothing can be written.
    std::fs::remove_dir_all(&directory).unwrap();
    let statement = authority.statement(t_now(), 500, 7);
    let result = node.accept_freshness_statement(&statement, &authority.roots, t_now());
    assert!(matches!(result, Err(TimeError::Watermark)), "{result:?}");
    assert_eq!(node.last_revocation_seq(), 0);
    assert_eq!(node.last_verified_at(), None);
    assert_eq!(
        node.freshness_at(t_now().plus(SECOND)),
        Freshness::Unverified
    );

    // The version guard refuses everything after a failed write.
    let next = authority.statement(t_now().plus(SECOND), 500, 7);
    let result = node.accept_freshness_statement(&next, &authority.roots, t_now().plus(SECOND));
    assert!(matches!(result, Err(TimeError::Watermark)), "{result:?}");
}

#[test]
fn a_statement_recorded_part_way_leaves_no_recorded_time() {
    // A state file two entries short of full: the two counters fit and the
    // time does not, so recording fails after the counters are written.
    let state = tempfile::tempdir().unwrap();
    let path = state.path().join("versions.json");
    let filler = sha256(b"filler").to_hex();
    let entries: Vec<String> = (0..MAX_ENTRIES.saturating_sub(2))
        .map(|i| {
            format!(r#"{{"digest":"{filler}","kind":"other","scope":"s-{i:05}","version":1}}"#)
        })
        .collect();
    let text = format!(
        r#"{{"entries":[{}],"schema":"tatarusgate/version-guard/v1"}}"#,
        entries.join(",")
    );
    std::fs::write(&path, text).unwrap();

    let authority = Authority::new();
    let mut node = start_node(&path);
    let statement = authority.statement(t_now(), 500, 7);
    let result = node.accept_freshness_statement(&statement, &authority.roots, t_now());
    assert!(matches!(result, Err(TimeError::Watermark)), "{result:?}");
    assert_eq!(
        node.freshness_at(t_now().plus(SECOND)),
        Freshness::Unverified
    );
    drop(node);

    // Only counters at most the statement's own were recorded, and no time:
    // a restarted node does not refuse the statement as already seen.
    let versions = VersionGuard::open(&path).unwrap();
    assert_eq!(
        versions.highest(FRESHNESS_TIME_KIND, CLUSTER).unwrap(),
        None
    );
    let seq = versions
        .highest(FRESHNESS_REVOCATION_SEQ_KIND, CLUSTER)
        .unwrap()
        .map(|(value, _)| value);
    assert_eq!(seq, Some(500));
}

#[test]
fn a_time_sample_older_than_the_recorded_time_is_refused_after_a_restart() {
    let authority = Authority::new();
    let state = tempfile::tempdir().unwrap();
    let path = state.path().join("versions.json");

    let mut node = restarted_node(&authority, &path);
    let kind = TimeSourceKind::SignedFreshnessStatement;
    let result = node.accept_time_sample(&kind, t_old(), t_old());
    assert!(matches!(result, Err(TimeError::Rollback)), "{result:?}");
    node.accept_time_sample(&kind, t_now().plus(SECOND), t_now().plus(SECOND))
        .unwrap();
}

#[test]
fn a_cluster_the_version_guard_cannot_name_is_refused() {
    let state = tempfile::tempdir().unwrap();
    let versions = Arc::new(VersionGuard::open(&state.path().join("versions.json")).unwrap());
    let result =
        AuthenticatedTimeGuard::with_version_guard("cluster one", MAX_AUTH_TIME_SKEW, versions);
    assert!(
        matches!(result, Err(TimeError::InvalidScope)),
        "{:?}",
        result.err()
    );
}
