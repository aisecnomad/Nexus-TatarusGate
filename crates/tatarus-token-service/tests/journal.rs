//! `CR-15`: the journaled store. What a restart keeps, what a crash leaves behind, what refuses
//! to open, and what the service does when its disk does not answer.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::fs;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use support::tree_state::ScriptedTreeState;
use support::wal::{ReceiptWal, engine, intent};
use support::{Phase1World, T0, cnf_for, name, pod, scopes, service_root, spiffe, tls_peer};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_net::PeerIdentity;
use tatarus_registry::StateIsolation;
use tatarus_token::{MintError as CoreMintError, Step};
use tatarus_token_service::{
    ExchangeCaller, ExchangeRequest, Fault, IntentRegistration, JournalError, JournalReport,
    JournaledStore, MintError, MintedToken, RenewalRequest, RevocationSet, RootMintRequest,
    StoreHealth, TokenService, WorkingKeyMaterial,
};
use tatarus_wal::framed::{
    FRAME_HEADER_LEN, FramedLog, FramedLogOptions, LogError, OsSegments, SegmentOpener,
    SegmentWriter,
};
use tatarus_wal::statement::DispatchIntent;
use tempfile::TempDir;

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);

fn unavailable_commit() -> MintError {
    MintError::CoreMint(CoreMintError::Unavailable(Step::Commit))
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn specialist_peer(world: &Phase1World) -> PeerIdentity {
    tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(42),
    )
}

fn exchange_to(token: &str, caller: &PeerIdentity) -> ExchangeRequest {
    ExchangeRequest {
        subject_token: token.to_owned(),
        caller: ExchangeCaller::Direct(caller.clone()),
        target_backend: name("payments-mcp"),
        target_tool: None,
        requested_scopes: scopes(&["payments:refund"]),
        operation_binding: None,
    }
}

fn renewal(token: &str, caller: &PeerIdentity) -> RenewalRequest {
    RenewalRequest {
        current_token: token.to_owned(),
        target_backend: name("payments-mcp"),
        caller: caller.clone(),
    }
}

/// A root addressed to `specialist-agent`, entered by the planner on pod `n`, living `ttl`.
fn specialist_root(n: u32, ttl: Option<Duration>) -> impl Fn(&Phase1World) -> RootMintRequest {
    move |world| RootMintRequest {
        requested_tree_ttl: ttl,
        ..service_root(
            world,
            "planner-agent",
            &pod(n),
            cnf_for(&n.to_be_bytes()),
            "specialist-agent",
            &["a2a:invoke"],
        )
    }
}

/// The journal's directory inside `dir`: the log makes it, mode 0700, and refuses a directory
/// others can read, which a temporary directory under the usual umask is.
fn journal_in(dir: &TempDir) -> PathBuf {
    dir.path().join("journal")
}

/// The one segment file of a journal.
fn segment_file(dir: &Path) -> PathBuf {
    let mut segments: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "log"))
        .collect();
    segments.sort();
    assert_eq!(segments.len(), 1, "one segment expected");
    segments.pop().unwrap()
}

/// The records of a journal, as bytes, in order.
fn frames_of(dir: &Path) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let (log, _) = FramedLog::open(dir, FramedLogOptions::default(), &mut |_, bytes| {
        frames.push(bytes.to_vec());
    })
    .unwrap();
    drop(log);
    frames
}

/// A fresh journal in `dir` holding exactly `frames`, each acknowledged.
fn journal_of(dir: &Path, frames: &[Vec<u8>]) {
    let (log, _) = FramedLog::open(dir, FramedLogOptions::default(), &mut |_, _| {}).unwrap();
    for frame in frames {
        block_on(log.append(frame.clone())).unwrap();
    }
    drop(log);
}

/// A service over a journal in its own directory, and the key it signs with, across restarts.
struct Journaled {
    world: Phase1World,
    dir: TempDir,
    svc: Option<TokenService>,
    specialist: PeerIdentity,
}

impl Journaled {
    fn new() -> Self {
        let world = Phase1World::new();
        let dir = TempDir::new().unwrap();
        let (store, report) = JournaledStore::open(&journal_in(&dir)).unwrap();
        assert_eq!(report.records, 0);
        let (_, catalog) = world.sign_and_load_catalog(&world.default_catalog_doc());
        let mut svc = TokenService::with_store(
            world.token_svc_spiffe.clone(),
            world.issuer_uri.clone(),
            SignatureAlgorithm::Es256,
            &world.keys,
            &world.roots,
            catalog,
            Box::new(store),
            T0,
        )
        .unwrap();
        svc.set_tree_state_lookup(ScriptedTreeState::clean());
        let specialist = specialist_peer(&world);
        Self {
            world,
            dir,
            svc: Some(svc),
            specialist,
        }
    }

    fn svc(&mut self) -> &mut TokenService {
        self.svc.as_mut().unwrap()
    }

    fn path(&self) -> PathBuf {
        journal_in(&self.dir)
    }

    fn root(&mut self, n: u32, ttl: Option<Duration>, now: UnixMillis) -> MintedToken {
        self.try_root(n, ttl, now).unwrap()
    }

    fn try_root(
        &mut self,
        n: u32,
        ttl: Option<Duration>,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        let request = specialist_root(n, ttl)(&self.world);
        let roots = &self.world.roots;
        self.svc
            .as_mut()
            .unwrap()
            .mint_root(request, roots, &RevocationSet::new(), now)
    }

    fn exchange(&mut self, token: &str, now: UnixMillis) -> Result<MintedToken, MintError> {
        let request = exchange_to(token, &self.specialist);
        let roots = &self.world.roots;
        self.svc
            .as_mut()
            .unwrap()
            .exchange(request, roots, &RevocationSet::new(), now)
    }

    fn renew(&mut self, token: &str, now: UnixMillis) -> Result<MintedToken, MintError> {
        let request = renewal(token, &self.specialist);
        let roots = &self.world.roots;
        self.svc
            .as_mut()
            .unwrap()
            .renew(request, roots, &RevocationSet::new(), now)
    }

    /// The process dies: the service is dropped without any closing step. The key the host
    /// keeps is what comes back.
    fn crash(&mut self) -> WorkingKeyMaterial {
        let material = self.svc().export_working_key().unwrap();
        drop(self.svc.take());
        material
    }

    /// The process starts again over the same directory with `material`.
    fn reopen(&mut self, material: WorkingKeyMaterial, now: UnixMillis) -> JournalReport {
        let (store, report) = JournaledStore::open(&self.path()).unwrap();
        let (_, catalog) = self
            .world
            .sign_and_load_catalog(&self.world.default_catalog_doc());
        let mut svc = TokenService::resume(
            self.world.token_svc_spiffe.clone(),
            self.world.issuer_uri.clone(),
            material,
            &self.world.roots,
            catalog,
            Box::new(store),
            now,
        )
        .unwrap();
        svc.set_tree_state_lookup(ScriptedTreeState::clean());
        self.svc = Some(svc);
        report
    }
}

// ============================================================================================
// (e) mint, exchange, renew, kill, reopen: every live tree still exchanges, every ended one is
// gone.
// ============================================================================================

#[test]
fn a_restarted_service_still_mints_in_every_live_tree_and_has_lost_the_ended_ones() {
    let mut j = Journaled::new();
    let live = j.root(1, None, T0);
    let ending = j.root(2, Some(MINUTE), T0);
    let child = j.exchange(&live.compact_jws, T0.plus(SECOND)).unwrap();
    let renewed = j
        .renew(&child.compact_jws, T0.plus(SECOND.saturating_mul(2)))
        .unwrap();
    let before = j.svc().txn_record(&live.claims.txn).unwrap().clone();
    assert_eq!(before.calls_minted, 3);
    let size_before = j.svc().store_size();
    assert_eq!((size_before.trees, size_before.lineages), (2, 4));

    // The process dies after the renewal was acknowledged.
    let material = j.crash();
    let later = T0.plus(MINUTE.saturating_mul(2));
    let report = j.reopen(material, later);
    assert_eq!(
        report.records, 5,
        "the key's activation, two roots, one exchange, one renewal"
    );
    assert!(report.torn_tail.is_none());
    assert_eq!((report.trees, report.lineages), (2, 4));

    // The live tree is as it was, counters included.
    assert_eq!(j.svc().txn_record(&live.claims.txn), Some(&before));
    assert_eq!(j.svc().store_health(), StoreHealth::Serving);

    // The ended tree goes when asked, with its records, and nothing of it mints again: not under
    // the clock as it stands, and not under one that ran back to when its token was live.
    assert_eq!(j.svc().drop_ended_trees(later), 1);
    assert!(j.svc().txn_record(&ending.claims.txn).is_none());
    assert!(j.renew(&ending.compact_jws, later).is_err());
    assert_eq!(
        j.renew(&ending.compact_jws, T0.plus(SECOND)).unwrap_err(),
        MintError::TreeExpiredOrExhausted
    );

    // The live tree exchanges and renews as before, under a clock at which its tokens are still
    // live: the renewed token's successor renews, the renewed one itself is still the one that
    // was renewed, and the root still exchanges.
    let soon = T0.plus(SECOND.saturating_mul(30));
    assert_eq!(
        j.renew(&child.compact_jws, soon).unwrap_err(),
        MintError::TokenAlreadyRenewed
    );
    let renewed_again = j.renew(&renewed.compact_jws, soon).unwrap();
    assert_eq!(renewed_again.claims.txn, live.claims.txn);
    let child_again = j.exchange(&live.compact_jws, soon).unwrap();
    assert_eq!(child_again.claims.txn, live.claims.txn);
    assert_eq!(
        j.svc().txn_record(&live.claims.txn).unwrap().calls_minted,
        5
    );
    let size = j.svc().store_size();
    assert_eq!((size.trees, size.lineages), (1, 5));
}

/// The negative of resuming: a service built over the replayed journal with a fresh key verifies
/// none of the earlier tokens. The trees are there; nothing in them mints until they end.
#[test]
fn a_fresh_working_key_verifies_no_token_of_a_replayed_tree() {
    let mut j = Journaled::new();
    let root = j.root(1, None, T0);
    drop(j.crash());
    let (store, report) = JournaledStore::open(&j.path()).unwrap();
    assert_eq!(report.trees, 1);
    let (_, catalog) = j
        .world
        .sign_and_load_catalog(&j.world.default_catalog_doc());
    let mut svc = TokenService::with_store(
        j.world.token_svc_spiffe.clone(),
        j.world.issuer_uri.clone(),
        SignatureAlgorithm::Es256,
        &j.world.keys,
        &j.world.roots,
        catalog,
        Box::new(store),
        T0,
    )
    .unwrap();
    svc.set_tree_state_lookup(ScriptedTreeState::clean());
    assert!(svc.txn_record(&root.claims.txn).is_some());
    assert!(matches!(
        svc.exchange(
            exchange_to(&root.compact_jws, &j.specialist),
            &j.world.roots,
            &RevocationSet::new(),
            T0.plus(SECOND),
        )
        .unwrap_err(),
        MintError::InvalidSubjectToken(_)
    ));
}

#[test]
fn resume_refuses_a_certificate_that_does_not_certify_the_key() {
    let j = Journaled::new();
    let other = Journaled::new();
    let mine = j.svc.as_ref().unwrap().export_working_key().unwrap();
    let theirs = other.svc.as_ref().unwrap().export_working_key().unwrap();
    let mixed = WorkingKeyMaterial {
        pkcs8: mine.pkcs8,
        certificate: theirs.certificate,
    };
    let (_, catalog) = j
        .world
        .sign_and_load_catalog(&j.world.default_catalog_doc());
    let dir = TempDir::new().unwrap();
    let (store, _) = JournaledStore::open(&journal_in(&dir)).unwrap();
    assert!(matches!(
        TokenService::resume(
            j.world.token_svc_spiffe.clone(),
            j.world.issuer_uri.clone(),
            mixed,
            &j.world.roots,
            catalog,
            Box::new(store),
            T0,
        )
        .err(),
        Some(MintError::KeyManagement(_))
    ));
}

// ============================================================================================
// Which key a journal belongs to: every activation and every early retirement is journaled by
// thumbprint, and a restart takes only the key last activated.
// ============================================================================================

/// The RFC 7638 thumbprint of `material`'s key, as the journal names it.
fn thumbprint(material: &WorkingKeyMaterial) -> String {
    SigningKey::from_pkcs8(SignatureAlgorithm::Es256, &material.pkcs8)
        .unwrap()
        .key_id()
        .as_str()
        .to_owned()
}

/// A copy of `material`, which the host keeps while handing the other to a restart.
fn kept(material: &WorkingKeyMaterial) -> WorkingKeyMaterial {
    WorkingKeyMaterial {
        pkcs8: material.pkcs8.clone(),
        certificate: material.certificate.clone(),
    }
}

impl Journaled {
    /// The process starts again over the same directory with `material`, and is refused.
    fn reopen_refused(&self, material: WorkingKeyMaterial, now: UnixMillis) -> MintError {
        let (store, _) = JournaledStore::open(&self.path()).unwrap();
        let (_, catalog) = self
            .world
            .sign_and_load_catalog(&self.world.default_catalog_doc());
        TokenService::resume(
            self.world.token_svc_spiffe.clone(),
            self.world.issuer_uri.clone(),
            material,
            &self.world.roots,
            catalog,
            Box::new(store),
            now,
        )
        .err()
        .expect("the resumption was refused")
    }

    fn rotate(&mut self, now: UnixMillis) {
        let (keys, roots) = (&self.world.keys, &self.world.roots);
        self.svc
            .as_mut()
            .unwrap()
            .rotate_working_key(SignatureAlgorithm::Es256, keys, roots, now)
            .unwrap();
    }
}

/// Another working key certified for the service in `world`, by a service that never wrote to
/// the journal.
fn another_key(world: &Phase1World, now: UnixMillis) -> WorkingKeyMaterial {
    let (_, catalog) = world.sign_and_load_catalog(&world.default_catalog_doc());
    TokenService::new(
        world.token_svc_spiffe.clone(),
        world.issuer_uri.clone(),
        SignatureAlgorithm::Es256,
        &world.keys,
        &world.roots,
        catalog,
        now,
    )
    .unwrap()
    .export_working_key()
    .unwrap()
}

fn key_management(error: &MintError) -> &str {
    let MintError::KeyManagement(why) = error else {
        panic!("refused for another reason: {error:?}");
    };
    why
}

/// A key rotated away from does not come back by being handed to a restart, though its
/// certificate is in force for hours yet: the journal names its successor.
#[test]
fn a_restart_takes_only_the_key_the_journal_last_activated() {
    let mut j = Journaled::new();
    j.root(1, None, T0);
    let first = j.svc().export_working_key().unwrap();
    let rotated_at = T0.plus(SECOND);
    j.rotate(rotated_at);
    let second = j.crash();
    assert_ne!(thumbprint(&first), thumbprint(&second));
    let frames = frames_of(&j.path());
    let text = String::from_utf8(frames.last().unwrap().clone()).unwrap();
    assert!(text.contains("\"kind\":\"key_activated\""), "{text}");
    assert!(text.contains(&thumbprint(&second)), "{text}");

    let later = rotated_at.plus(SECOND);
    let refused = j.reopen_refused(kept(&first), later);
    assert_eq!(
        key_management(&refused),
        "the working key was superseded on record"
    );
    // The key last activated resumes, and resuming journals nothing: the journal names it.
    let report = j.reopen(kept(&second), later);
    assert_eq!(report.records, 3, "two activations and a root");
    let material = j.crash();
    assert_eq!(frames_of(&j.path()).len(), 3);
    // Still the one key, as often as the host restarts.
    j.reopen(material, later);
    assert!(j.try_root(2, None, later).is_ok());

    // A key the journal never named, certified for this service all the same, is no better.
    let foreign = another_key(&j.world, later);
    drop(j.crash());
    let refused = j.reopen_refused(foreign, later);
    assert_eq!(
        key_management(&refused),
        "the journal names another working key"
    );
}

/// The remedy for a leaked key: rotate, then retire. The retirement is on record by
/// thumbprint, survives a checkpoint, and the leaked key is refused at every restart after it.
#[test]
fn a_key_retired_on_record_is_refused_at_every_restart() {
    let mut j = Journaled::new();
    let leaked = j.svc().export_working_key().unwrap();
    let rotated_at = T0.plus(SECOND);
    j.rotate(rotated_at);
    j.svc().retire_superseded_working_keys(rotated_at).unwrap();
    // Nothing is left to retire: a second call writes nothing.
    j.svc().retire_superseded_working_keys(rotated_at).unwrap();
    let current = j.crash();
    let frames = frames_of(&j.path());
    assert_eq!(frames.len(), 3, "two activations and one retirement");
    let text = String::from_utf8(frames[2].clone()).unwrap();
    assert!(text.contains("\"kind\":\"keys_retired\""), "{text}");
    assert!(text.contains(&thumbprint(&leaked)), "{text}");

    let later = rotated_at.plus(SECOND);
    let refused = j.reopen_refused(kept(&leaked), later);
    assert_eq!(
        key_management(&refused),
        "the working key was retired on record"
    );

    // A checkpoint carries the keys on record in its snapshot.
    j.reopen(kept(&current), later);
    j.svc().checkpoint(later).unwrap();
    let material = j.crash();
    assert_eq!(frames_of(&j.path()).len(), 1);
    let refused = j.reopen_refused(kept(&leaked), later);
    assert_eq!(
        key_management(&refused),
        "the working key was retired on record"
    );
    j.reopen(material, later);
    assert!(j.try_root(1, None, later).is_ok());
}

/// A journal that names no key yet, as one written before keys were journaled does, takes the
/// key it is resumed with, and journals it: from then on that key is the journal's.
#[test]
fn a_journal_that_names_no_key_takes_the_first_it_is_resumed_with() {
    let mut j = Journaled::new();
    let theirs = j.crash();
    let material = another_key(&j.world, T0);
    j.dir = TempDir::new().unwrap();
    let report = j.reopen(kept(&material), T0);
    assert_eq!(report.records, 0);
    drop(j.crash());
    let frames = frames_of(&j.path());
    assert_eq!(frames.len(), 1);
    let text = String::from_utf8(frames[0].clone()).unwrap();
    assert!(text.contains("\"kind\":\"key_activated\""), "{text}");
    assert!(text.contains(&thumbprint(&material)), "{text}");
    let refused = j.reopen_refused(theirs, T0);
    assert_eq!(
        key_management(&refused),
        "the journal names another working key"
    );
    j.reopen(material, T0);
}

/// Replay holds key records to what the record says: a key activated twice, a retirement of
/// the key in use, a key retired twice and a retirement that names no key each refuse the open.
#[test]
fn a_key_record_that_does_not_fit_the_keys_on_record_refuses_the_open() {
    let mut j = Journaled::new();
    let first = j.svc().export_working_key().unwrap();
    let rotated_at = T0.plus(SECOND);
    j.rotate(rotated_at);
    j.svc().retire_superseded_working_keys(rotated_at).unwrap();
    let second = j.crash();
    let frames = frames_of(&j.path());
    assert_eq!(frames.len(), 3);
    let (a, b) = (thumbprint(&first), thumbprint(&second));

    // The second activation names the first key again.
    assert_refused(
        &[frames[0].clone(), edited(&frames[1], &b, &a)],
        2,
        Fault::KeyRecord,
    );
    // The retirement names the key in use.
    assert_refused(
        &[
            frames[0].clone(),
            frames[1].clone(),
            edited(&frames[2], &a, &b),
        ],
        3,
        Fault::KeyRecord,
    );
    // The retirement again, numbered and chained as the fourth record.
    let again = edited(
        &edited(
            &frames[2],
            &digest_text(&sha256(&frames[1])),
            &digest_text(&sha256(&frames[2])),
        ),
        "\"seq\":3",
        "\"seq\":4",
    );
    assert_refused(
        &[
            frames[0].clone(),
            frames[1].clone(),
            frames[2].clone(),
            again,
        ],
        4,
        Fault::KeyRecord,
    );
    // A retirement of no key.
    assert_refused(
        &[
            frames[0].clone(),
            frames[1].clone(),
            edited(&frames[2], &format!("[\"{a}\"]"), "[]"),
        ],
        3,
        Fault::KeyRecord,
    );
}

// ============================================================================================
// (e) a torn tail is repaired and the mint it belonged to is absent; damage before a good
// record refuses to open.
// ============================================================================================

/// The crash model, both sides. Killed after the last append's `fdatasync` returned, the last
/// mint is there on restart. Killed while its frame was being written, the frame is a torn
/// tail: the log cuts it, and the mint that was never acknowledged is not there.
#[test]
fn a_torn_tail_is_repaired_and_the_unacknowledged_mint_is_absent() {
    let mut j = Journaled::new();
    let kept = j.root(1, None, T0);
    j.exchange(&kept.compact_jws, T0).unwrap();
    let last = j.root(3, None, T0);

    // Killed after the sync: everything is there.
    let material = j.crash();
    let report = j.reopen(material, T0.plus(SECOND));
    assert_eq!(
        report.records, 4,
        "the key's activation, two roots, one exchange"
    );
    assert!(report.torn_tail.is_none());
    assert!(j.svc().txn_record(&last.claims.txn).is_some());

    // Killed with the last frame half written: the tail is cut, and the last mint was never
    // acknowledged, so its tree is not there. The earlier records are untouched.
    let material = j.crash();
    let file = segment_file(&j.path());
    let intact = fs::metadata(&file).unwrap().len();
    let truncated = fs::OpenOptions::new().write(true).open(&file).unwrap();
    truncated.set_len(intact.saturating_sub(10)).unwrap();
    drop(truncated);
    let report = j.reopen(material, T0.plus(SECOND));
    assert_eq!(report.records, 3);
    let torn = report.torn_tail.unwrap();
    assert_eq!(
        torn.bytes,
        intact.saturating_sub(10).saturating_sub(torn.offset)
    );
    assert!(j.svc().txn_record(&last.claims.txn).is_none());
    assert_eq!(
        j.renew(&last.compact_jws, T0.plus(SECOND)).unwrap_err(),
        MintError::TreeExpiredOrExhausted
    );
    assert!(j.svc().txn_record(&kept.claims.txn).is_some());
    assert_eq!(
        j.svc().txn_record(&kept.claims.txn).unwrap().calls_minted,
        2
    );
    assert!(j.exchange(&kept.compact_jws, T0.plus(SECOND)).is_ok());
}

#[test]
fn damage_before_a_good_record_refuses_to_open() {
    let mut j = Journaled::new();
    let root = j.root(1, None, T0);
    j.exchange(&root.compact_jws, T0).unwrap();
    drop(j.crash());

    // One bit in the body of the first record, the key's activation, with the others whole
    // after it.
    let file = segment_file(&j.path());
    let mut bytes = fs::read(&file).unwrap();
    let at = FRAME_HEADER_LEN + 5;
    bytes[at] ^= 0x01;
    fs::write(&file, &bytes).unwrap();
    assert!(matches!(
        JournaledStore::open(&j.path()).err(),
        Some(JournalError::Log(LogError::Corrupt { .. }))
    ));

    // The file was left as it was: put the bit back and the journal opens whole.
    bytes[at] ^= 0x01;
    fs::write(&file, &bytes).unwrap();
    let (store, report) = JournaledStore::open(&j.path()).unwrap();
    assert_eq!((report.records, report.trees, report.lineages), (3, 1, 2));
    drop(store);
}

// ============================================================================================
// (c) replay validates ordering, the chain and the record kind.
// ============================================================================================

/// `JournaledStore::open` on a journal made of `frames`, which must be refused with `fault` at
/// record `seq`.
fn assert_refused(frames: &[Vec<u8>], seq: u64, fault: Fault) {
    let dir = TempDir::new().unwrap();
    journal_of(&journal_in(&dir), frames);
    match JournaledStore::open(&journal_in(&dir)) {
        Err(JournalError::Record {
            seq: at,
            fault: why,
        }) => assert_eq!((at, why), (seq, fault)),
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("the journal opened"),
    }
}

/// A digest as canonical JSON writes it, quotes included.
fn digest_text(digest: &Sha256Digest) -> String {
    String::from_utf8(canonical_bytes_of(digest).unwrap()).unwrap()
}

/// `frame` with the first `old` replaced by `new`, which must be there.
fn edited(frame: &[u8], old: &str, new: &str) -> Vec<u8> {
    let text = String::from_utf8(frame.to_vec()).unwrap();
    assert!(text.contains(old), "{old} not in {text}");
    text.replacen(old, new, 1).into_bytes()
}

#[test]
fn a_record_out_of_order_off_the_chain_or_of_an_unknown_kind_refuses_the_open() {
    let mut j = Journaled::new();
    let root = j.root(1, None, T0);
    j.exchange(&root.compact_jws, T0).unwrap();
    j.root(2, None, T0);
    drop(j.crash());
    let frames = frames_of(&j.path());
    assert_eq!(
        frames.len(),
        4,
        "the key's activation, a root, an exchange, a root"
    );

    // The same records in the same order open.
    let same = TempDir::new().unwrap();
    journal_of(&journal_in(&same), &frames);
    let (store, report) = JournaledStore::open(&journal_in(&same)).unwrap();
    assert_eq!((report.records, report.trees), (4, 2));
    drop(store);

    // A gap: the third record where the second should be.
    assert_refused(
        &[frames[0].clone(), frames[2].clone()],
        2,
        Fault::OutOfOrder,
    );
    // The first two swapped.
    assert_refused(
        &[frames[1].clone(), frames[0].clone()],
        1,
        Fault::OutOfOrder,
    );
    // The second record says the right number but names another predecessor.
    let prev = digest_text(&sha256(&frames[0]));
    let elsewhere = digest_text(&sha256(b"another record"));
    assert_refused(
        &[frames[0].clone(), edited(&frames[1], &prev, &elsewhere)],
        2,
        Fault::ChainBroken,
    );
    // A token for a tree that was never opened: the exchange as the first record, numbered and
    // chained as a first record is.
    let orphan = edited(
        &edited(
            &frames[2],
            &digest_text(&sha256(&frames[1])),
            &digest_text(&Sha256Digest::from_bytes([0; 32])),
        ),
        "\"seq\":3",
        "\"seq\":1",
    );
    assert_refused(&[orphan], 1, Fault::UnknownTree);
    // A transition kind this build does not know.
    let unknown_kind = edited(
        &frames[0],
        "\"kind\":\"key_activated\"",
        "\"kind\":\"key_borrowed\"",
    );
    assert_refused(&[unknown_kind], 1, Fault::Unreadable);
    // A record format this build does not read.
    let unknown_format = edited(&frames[0], "\"v\":1", "\"v\":2");
    assert_refused(&[unknown_format], 1, Fault::Unreadable);
    // Not a record at all.
    assert_refused(&[b"not a journal record".to_vec()], 1, Fault::Unreadable);
}

#[test]
fn a_snapshot_is_the_first_record_or_the_journal_is_refused() {
    let mut j = Journaled::new();
    let root = j.root(1, None, T0);
    j.exchange(&root.compact_jws, T0).unwrap();
    j.svc().checkpoint(T0).unwrap();
    drop(j.crash());
    let snapshot = frames_of(&j.path());
    assert_eq!(snapshot.len(), 1, "a checkpoint leaves one record");

    let mut other = Journaled::new();
    other.root(1, None, T0);
    drop(other.crash());
    let first = frames_of(&other.path());

    // The snapshot after another record, renumbered and chained correctly, is still refused:
    // it stands for the whole state, which a record before it contradicts.
    let prev_of_first = digest_text(&sha256(&first[0]));
    let zero = digest_text(&Sha256Digest::from_bytes([0; 32]));
    let second = edited(
        &edited(&snapshot[0], "\"seq\":1", "\"seq\":2"),
        &zero,
        &prev_of_first,
    );
    assert_refused(&[first[0].clone(), second], 2, Fault::SnapshotNotFirst);
}

// ============================================================================================
// (b) a journal that does not answer refuses the mint, and poisons nothing silently.
// ============================================================================================

const FAIL_NOTHING: u8 = 0;
const FAIL_WRITE: u8 = 1;
const FAIL_SYNC: u8 = 2;

/// Segment files whose write or synchronisation fails on demand.
struct FailingSegments {
    mode: Arc<AtomicU8>,
}

struct FailingWriter {
    inner: Box<dyn SegmentWriter>,
    mode: Arc<AtomicU8>,
}

impl SegmentWriter for FailingWriter {
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.mode.load(Ordering::SeqCst) == FAIL_WRITE {
            return Err(io::Error::other("the disk refused the write"));
        }
        self.inner.write_all(bytes)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        if self.mode.load(Ordering::SeqCst) == FAIL_SYNC {
            return Err(io::Error::other("the disk refused the sync"));
        }
        self.inner.sync_data()
    }
}

impl SegmentOpener for FailingSegments {
    fn create(&self, path: &Path) -> io::Result<Box<dyn SegmentWriter>> {
        Ok(Box::new(FailingWriter {
            inner: OsSegments.create(path)?,
            mode: self.mode.clone(),
        }))
    }

    fn append(&self, path: &Path) -> io::Result<Box<dyn SegmentWriter>> {
        Ok(Box::new(FailingWriter {
            inner: OsSegments.append(path)?,
            mode: self.mode.clone(),
        }))
    }
}

/// A journaled service whose disk fails as `mode` says, and what a restart then finds. `ghost`
/// is whether the refused mint's record is on disk after the failure: a write that failed
/// left nothing, a sync that failed left the frame, which a restart replays as a tree whose root
/// no one holds.
fn disk_failure(mode: u8, ghost: bool) {
    let world = Phase1World::new();
    let dir = TempDir::new().unwrap();
    let switch = Arc::new(AtomicU8::new(FAIL_NOTHING));
    let (store, _) = JournaledStore::open_with(
        &journal_in(&dir),
        Arc::new(FailingSegments {
            mode: switch.clone(),
        }),
    )
    .unwrap();
    let (_, catalog) = world.sign_and_load_catalog(&world.default_catalog_doc());
    let mut svc = TokenService::with_store(
        world.token_svc_spiffe.clone(),
        world.issuer_uri.clone(),
        SignatureAlgorithm::Es256,
        &world.keys,
        &world.roots,
        catalog,
        Box::new(store),
        T0,
    )
    .unwrap();
    svc.set_tree_state_lookup(ScriptedTreeState::clean());
    let specialist = specialist_peer(&world);
    let rev = RevocationSet::new();
    let first = svc
        .mint_root(specialist_root(1, None)(&world), &world.roots, &rev, T0)
        .unwrap();
    assert_eq!(svc.store_health(), StoreHealth::Serving);

    // The disk fails. The mint is refused as an outage at the commit, and nothing of it is held.
    switch.store(mode, Ordering::SeqCst);
    assert_eq!(
        svc.mint_root(specialist_root(2, None)(&world), &world.roots, &rev, T0)
            .unwrap_err(),
        unavailable_commit()
    );
    assert_eq!(svc.store_health(), StoreHealth::Poisoned);
    let size = svc.store_size();
    assert_eq!((size.trees, size.lineages, size.pod_bindings), (1, 1, 1));

    // From then on every change is refused, whether or not the disk has recovered: nothing is
    // acknowledged that is not known to be on disk, until the journal is replayed as it is.
    switch.store(FAIL_NOTHING, Ordering::SeqCst);
    assert_eq!(
        svc.exchange(
            exchange_to(&first.compact_jws, &specialist),
            &world.roots,
            &rev,
            T0
        )
        .unwrap_err(),
        unavailable_commit()
    );
    assert_eq!(
        svc.mint_root(specialist_root(3, None)(&world), &world.roots, &rev, T0)
            .unwrap_err(),
        unavailable_commit()
    );
    let wal = ReceiptWal::new(&world);
    let statement = DispatchIntent {
        txn: first.claims.txn.clone(),
        sub: first.claims.sub.clone(),
        actor: specialist.spiffe_id().clone(),
        ..intent(&engine(), 1, T0)
    };
    assert_eq!(
        svc.register_durable_intent(&wal.attest(statement), T0)
            .unwrap_err(),
        unavailable_commit()
    );
    assert_eq!(svc.drop_ended_trees(T0.plus(MINUTE.saturating_mul(20))), 0);
    assert_eq!(svc.checkpoint(T0).unwrap_err(), unavailable_commit());
    // A rotation is refused at its activation, which the journal must name before the key
    // signs: the active key keeps signing, and the new one stays prepared, signing nothing.
    let active = svc.active_working_certificate().clone();
    assert_eq!(
        svc.rotate_working_key(SignatureAlgorithm::Es256, &world.keys, &world.roots, T0)
            .unwrap_err(),
        unavailable_commit()
    );
    assert_eq!(svc.active_working_certificate(), &active);
    assert!(svc.prepared_working_certificate().is_some());
    let material = svc.export_working_key().unwrap();
    drop(svc);

    // The restart reads what is really on disk.
    let (store, report) = JournaledStore::open(&journal_in(&dir)).unwrap();
    assert_eq!(report.trees, if ghost { 2 } else { 1 });
    let (_, catalog) = world.sign_and_load_catalog(&world.default_catalog_doc());
    let mut svc = TokenService::resume(
        world.token_svc_spiffe.clone(),
        world.issuer_uri.clone(),
        material,
        &world.roots,
        catalog,
        Box::new(store),
        T0,
    )
    .unwrap();
    svc.set_tree_state_lookup(ScriptedTreeState::clean());
    assert_eq!(svc.store_health(), StoreHealth::Serving);
    assert!(
        svc.exchange(
            exchange_to(&first.compact_jws, &specialist),
            &world.roots,
            &rev,
            T0
        )
        .is_ok()
    );
}

#[test]
fn a_write_that_fails_refuses_the_mint_and_leaves_nothing_on_disk() {
    disk_failure(FAIL_WRITE, false);
}

/// The one duplicate the log's contract allows: the frame was written and its sync failed, so
/// the mint was refused and the record is on disk all the same. A restart replays it; the tree
/// has a root no caller was given, which mints nothing, and ends like any other.
#[test]
fn a_sync_that_fails_refuses_the_mint_and_may_leave_its_record_behind() {
    disk_failure(FAIL_SYNC, true);
}

// ============================================================================================
// (d) compaction: ended trees and aged intents are logged events, a checkpoint replaces the
// journal, and a pod's binding is released with its tree.
// ============================================================================================

#[test]
fn a_checkpoint_replaces_the_journal_with_one_record_that_replays_to_the_same_state() {
    let mut j = Journaled::new();
    let live = j.root(1, None, T0);
    let ending = j.root(2, Some(MINUTE), T0);
    let child = j.exchange(&live.compact_jws, T0).unwrap();
    j.renew(&child.compact_jws, T0).unwrap();
    let wal = ReceiptWal::new(&j.world);
    let statement = DispatchIntent {
        txn: live.claims.txn.clone(),
        sub: live.claims.sub.clone(),
        actor: j.specialist.spiffe_id().clone(),
        ..intent(&engine(), 1, T0)
    };
    assert_eq!(
        j.svc()
            .register_durable_intent(&wal.attest(statement.clone()), T0),
        Ok(IntentRegistration::Stored)
    );

    // The checkpoint drops the ended tree and writes the rest as one record.
    let later = T0.plus(MINUTE.saturating_mul(2));
    j.svc().checkpoint(later).unwrap();
    assert!(j.svc().txn_record(&ending.claims.txn).is_none());
    let record = j.svc().txn_record(&live.claims.txn).unwrap().clone();
    let size = j.svc().store_size();
    assert_eq!(
        (size.trees, size.lineages, size.intents, size.pod_bindings),
        (1, 3, 1, 2)
    );

    // A mint after the checkpoint is appended after the snapshot. The root is exchanged under
    // a clock at which it is still live: the tree is, whatever the clock said at the checkpoint.
    let soon = T0.plus(SECOND.saturating_mul(30));
    let child_after = j.exchange(&live.compact_jws, soon).unwrap();
    let material = j.crash();
    assert_eq!(frames_of(&j.path()).len(), 2);
    let report = j.reopen(material, later);
    assert_eq!(report.records, 2);
    assert_eq!((report.trees, report.lineages, report.intents), (1, 4, 1));
    let mut expected = record;
    expected.calls_minted += 1;
    // The specialist proved itself for that exchange, which moved the tree's window.
    expected.last_actor_pop_at = soon;
    assert_eq!(j.svc().txn_record(&live.claims.txn), Some(&expected));
    let size = j.svc().store_size();
    assert_eq!(
        (size.trees, size.lineages, size.intents, size.pod_bindings),
        (1, 4, 1, 2)
    );

    // What the snapshot carried is good for a mint: the intent on record is minted against, once.
    let bound = |j: &mut Journaled| {
        let request = ExchangeRequest {
            target_tool: Some(statement.tool.clone()),
            operation_binding: Some((statement.operation_id.clone(), statement.request_digest)),
            ..exchange_to(&live.compact_jws, &j.specialist)
        };
        let roots = &j.world.roots;
        j.svc
            .as_mut()
            .unwrap()
            .exchange(request, roots, &RevocationSet::new(), T0.plus(SECOND))
    };
    assert!(bound(&mut j).is_ok());
    assert_eq!(
        bound(&mut j).unwrap_err(),
        MintError::OperationAlreadyMinted(statement.operation_id.clone())
    );
    // The one token for the operation is remembered across the next restart too.
    let material = j.crash();
    j.reopen(material, later);
    assert_eq!(
        bound(&mut j).unwrap_err(),
        MintError::OperationAlreadyMinted(statement.operation_id.clone())
    );
    assert!(j.renew(&child_after.compact_jws, soon.plus(SECOND)).is_ok());
}

#[test]
fn a_pods_binding_is_released_when_its_tree_ends_and_not_before() {
    let mut j = Journaled::new();
    // The planner is `PerTxnPod`: pod 7 serves one tree.
    let first = j.root(7, Some(MINUTE), T0);
    assert_eq!(j.svc().store_size().pod_bindings, 1);
    assert_eq!(
        j.try_root(7, Some(MINUTE), T0.plus(SECOND)).unwrap_err(),
        MintError::StateIsolationViolation {
            isolation: StateIsolation::PerTxnPod,
            pod_uid: pod(7),
        }
    );
    // The binding is replayed with the tree, and holds as long as the tree does.
    let material = j.crash();
    j.reopen(material, T0.plus(SECOND));
    assert_eq!(j.svc().store_size().pod_bindings, 1);
    assert!(matches!(
        j.try_root(7, Some(MINUTE), T0.plus(SECOND)).unwrap_err(),
        MintError::StateIsolationViolation { .. }
    ));

    // Once the tree has ended, the next root drops it and the pod is free to serve another.
    let after = T0.plus(MINUTE).plus(SECOND);
    let second = j.root(7, Some(MINUTE), after);
    assert_ne!(second.claims.txn, first.claims.txn);
    assert!(j.svc().txn_record(&first.claims.txn).is_none());
    assert_eq!(j.svc().store_size().pod_bindings, 1);

    // The same through the compaction a scheduler asks for, and after a restart.
    let later = after.plus(MINUTE).plus(SECOND);
    let material = j.crash();
    j.reopen(material, later);
    assert_eq!(j.svc().store_size().pod_bindings, 1);
    assert_eq!(j.svc().drop_ended_trees(later), 1);
    assert_eq!(j.svc().store_size().pod_bindings, 0);
    let material = j.crash();
    let report = j.reopen(material, later);
    assert_eq!(report.trees, 0);
    assert_eq!(j.svc().store_size().pod_bindings, 0);
    assert!(j.try_root(7, Some(MINUTE), later).is_ok());
}

/// A `SingleUser` pod is bound to its user, not to a tree: it is held while any of the user's
/// trees whose tokens used it is held, and released with the last of them.
#[test]
fn a_single_user_pods_binding_outlives_each_tree_but_not_the_last() {
    let mut j = Journaled::new();
    let short = j.root(1, Some(MINUTE), T0);
    let long = j.root(2, Some(MINUTE.saturating_mul(10)), T0);
    // The specialist on pod 42 is `SingleUser`; both trees are the scheduler's.
    j.exchange(&short.compact_jws, T0).unwrap();
    j.exchange(&long.compact_jws, T0).unwrap();
    // Two planner pods and the specialist's: three bindings.
    assert_eq!(j.svc().store_size().pod_bindings, 3);

    let after_short = T0.plus(MINUTE).plus(SECOND);
    assert_eq!(j.svc().drop_ended_trees(after_short), 1);
    // The short tree's planner pod is free; the specialist's pod is still held by the long tree.
    assert_eq!(j.svc().store_size().pod_bindings, 2);
    assert!(
        j.exchange(&long.compact_jws, T0.plus(SECOND.saturating_mul(30)))
            .is_ok()
    );

    let after_long = T0.plus(MINUTE.saturating_mul(10)).plus(SECOND);
    let material = j.crash();
    j.reopen(material, after_long);
    assert_eq!(j.svc().store_size().pod_bindings, 2);
    assert_eq!(j.svc().drop_ended_trees(after_long), 1);
    assert_eq!(j.svc().store_size().pod_bindings, 0);
}

/// Aged intents go as a logged compaction, so a restart finds none past their time; and the
/// intents that are live are there to be minted against.
#[test]
fn intents_on_record_survive_a_restart_and_aged_ones_do_not() {
    let mut j = Journaled::new();
    let root = j.root(1, None, T0);
    let wal = ReceiptWal::new(&j.world);
    let actor = j.specialist.spiffe_id().clone();
    let for_tree = |n: u8, time: UnixMillis| DispatchIntent {
        txn: root.claims.txn.clone(),
        sub: root.claims.sub.clone(),
        actor: actor.clone(),
        ..intent(&engine(), n, time)
    };
    let early = for_tree(1, T0);
    assert_eq!(
        j.svc()
            .register_durable_intent(&wal.attest(early.clone()), T0),
        Ok(IntentRegistration::Stored)
    );
    // Written half a minute on, while the root token can still be exchanged for it.
    let late_at = T0.plus(SECOND.saturating_mul(30));
    let late = for_tree(2, late_at);
    assert_eq!(
        j.svc()
            .register_durable_intent(&wal.attest(late.clone()), late_at),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(j.svc().store_size().intents, 2);

    // The early intent ages out one call window past its deadline. Offering the late one again
    // then changes nothing about it (its own call has ended, and it stays on record), and still
    // drops the aged one, as a logged compaction.
    let aged = T0.plus(MINUTE).plus(MINUTE.saturating_mul(60));
    assert_eq!(
        j.svc()
            .register_durable_intent(&wal.attest(late.clone()), aged),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(j.svc().store_size().intents, 1);

    let material = j.crash();
    let report = j.reopen(material, aged);
    assert_eq!(
        report.records, 5,
        "the key's activation, a root, two intents, one compaction"
    );
    assert_eq!(report.intents, 1);
    // The early intent is gone: an exchange for its operation finds none.
    let bound = |j: &mut Journaled, statement: &DispatchIntent, now: UnixMillis| {
        let request = ExchangeRequest {
            target_tool: Some(statement.tool.clone()),
            operation_binding: Some((statement.operation_id.clone(), statement.request_digest)),
            ..exchange_to(&root.compact_jws, &j.specialist)
        };
        let roots = &j.world.roots;
        j.svc
            .as_mut()
            .unwrap()
            .exchange(request, roots, &RevocationSet::new(), now)
    };
    // Under a clock at which the root token is live, since the token is checked first.
    assert_eq!(
        bound(&mut j, &early, late_at).unwrap_err(),
        MintError::CoreMint(CoreMintError::NoIntent)
    );
    // The late one is there, and good for its one token, within its call window.
    assert!(bound(&mut j, &late, late_at.plus(SECOND.saturating_mul(10))).is_ok());
}

// ============================================================================================
// (a) one append per mint; (c) a revocation applied is a journaled transition.
// ============================================================================================

/// A root, an exchange and a renewal each write one record. A root that finds trees ended
/// drops them in its own record, so it too is one append, and a refused mint writes nothing.
#[test]
fn every_mint_is_one_append_and_a_root_compacts_in_its_own_record() {
    let mut j = Journaled::new();
    let ending = j.root(1, Some(MINUTE), T0);
    let live = j.root(2, None, T0);
    let child = j.exchange(&live.compact_jws, T0.plus(SECOND)).unwrap();
    j.renew(&child.compact_jws, T0.plus(SECOND.saturating_mul(2)))
        .unwrap();

    // Refused: pod 2 serves the live tree. Nothing is written for it.
    let after = T0.plus(MINUTE).plus(SECOND);
    assert!(matches!(
        j.try_root(2, None, after).unwrap_err(),
        MintError::StateIsolationViolation { .. }
    ));
    assert_eq!(j.svc().store_size().trees, 2);

    // The first tree has ended. The next root drops it in the record that opens the new tree,
    // and pod 1, freed with it, serves the new tree.
    let reused = j.root(1, None, after);
    assert!(j.svc().txn_record(&ending.claims.txn).is_none());
    let size = j.svc().store_size();
    assert_eq!((size.trees, size.lineages, size.pod_bindings), (2, 4, 3));

    let material = j.crash();
    let report = j.reopen(material, after);
    assert_eq!(
        report.records, 6,
        "the key's activation, two roots, an exchange, a renewal and a root that compacted"
    );
    assert_eq!((report.trees, report.lineages), (2, 4));
    assert!(j.svc().txn_record(&ending.claims.txn).is_none());
    assert!(j.svc().txn_record(&reused.claims.txn).is_some());
    assert_eq!(j.svc().store_size().pod_bindings, 3);
}

/// A revocation applied to the service's own state outlives the set a mint is given: the tree
/// mints nothing under an empty set, after a restart too, and the other trees are untouched.
#[test]
fn a_revoked_tree_mints_nothing_across_a_restart_whatever_set_a_mint_is_given() {
    use tatarus_token_service::RevocationSelector;

    let mut j = Journaled::new();
    let revoked = j.root(1, None, T0);
    let child = j.exchange(&revoked.compact_jws, T0).unwrap();
    let spared = j.root(2, None, T0);
    let revoked_kind = || MintError::Revoked {
        kind: "txn",
        advisory: false,
    };

    // Selectors that name no tree end none, and write nothing.
    let actor = RevocationSelector::Workload(j.specialist.spiffe_id().clone());
    assert_eq!(j.svc().apply_revocation(&actor, T0).unwrap(), 0);

    let by_txn = RevocationSelector::Txn(revoked.claims.txn.clone());
    assert_eq!(j.svc().apply_revocation(&by_txn, T0).unwrap(), 1);
    // Applied again it changes nothing, and writes nothing.
    assert_eq!(j.svc().apply_revocation(&by_txn, T0).unwrap(), 0);
    assert_eq!(
        j.exchange(&revoked.compact_jws, T0).unwrap_err(),
        revoked_kind()
    );
    assert_eq!(j.renew(&child.compact_jws, T0).unwrap_err(), revoked_kind());
    assert!(j.exchange(&spared.compact_jws, T0).is_ok());

    let material = j.crash();
    let report = j.reopen(material, T0);
    assert_eq!(
        report.records, 6,
        "the key's activation, two roots, two exchanges and one revocation"
    );
    assert_eq!(
        j.exchange(&revoked.compact_jws, T0.plus(SECOND))
            .unwrap_err(),
        revoked_kind()
    );
    assert_eq!(
        j.renew(&child.compact_jws, T0.plus(SECOND)).unwrap_err(),
        revoked_kind()
    );
    assert!(j.exchange(&spared.compact_jws, T0.plus(SECOND)).is_ok());

    // A subject's revocation reaches every tree of the subject that is not revoked already,
    // and survives a checkpoint, which carries it in the snapshot.
    let by_subject = RevocationSelector::Subject(spared.claims.sub.clone());
    assert_eq!(
        j.svc()
            .apply_revocation(&by_subject, T0.plus(SECOND))
            .unwrap(),
        1
    );
    j.svc().checkpoint(T0.plus(SECOND)).unwrap();
    let material = j.crash();
    let report = j.reopen(material, T0.plus(SECOND));
    assert_eq!((report.records, report.trees), (1, 2));
    assert_eq!(
        j.exchange(&spared.compact_jws, T0.plus(SECOND))
            .unwrap_err(),
        MintError::Revoked {
            kind: "sub",
            advisory: false,
        }
    );
    assert_eq!(
        j.exchange(&revoked.compact_jws, T0.plus(SECOND))
            .unwrap_err(),
        revoked_kind()
    );
}

/// The ephemeral store, for contrast: what `TokenService::new` builds holds nothing past the
/// service. A second service over its own ephemeral store knows none of the first one's trees.
#[test]
fn an_ephemeral_service_keeps_nothing_past_itself() {
    let world = Phase1World::new();
    let mut first = world.new_service();
    let root = first
        .mint_root(
            specialist_root(1, None)(&world),
            &world.roots,
            &RevocationSet::new(),
            T0,
        )
        .unwrap();
    assert!(first.txn_record(&root.claims.txn).is_some());
    let material = first.export_working_key().unwrap();
    drop(first);

    let (_, catalog) = world.sign_and_load_catalog(&world.default_catalog_doc());
    let mut second = TokenService::resume(
        world.token_svc_spiffe.clone(),
        world.issuer_uri.clone(),
        material,
        &world.roots,
        catalog,
        Box::new(tatarus_token_service::EphemeralStore::new()),
        T0,
    )
    .unwrap();
    second.set_tree_state_lookup(ScriptedTreeState::clean());
    assert!(second.txn_record(&root.claims.txn).is_none());
    // The token verifies under the resumed key; it is the tree that is gone.
    assert_eq!(
        second
            .exchange(
                exchange_to(&root.compact_jws, &specialist_peer(&world)),
                &world.roots,
                &RevocationSet::new(),
                T0,
            )
            .unwrap_err(),
        MintError::TreeExpiredOrExhausted
    );
}
