//! Exercise the memory guard at its read, write and search entry points.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tatarus_core::{
    BackendName, DataZone, GroupName, ManualClock, Namespace, OperationId, SpiffeId, Subject,
    TaintFlags, TaintView, ToolName, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::{Secret, sha256};
use tatarus_inspection::{DetectorPin, SpotlightingSeed};
use tatarus_memory::erasure::{Plan, Selector, Target};
use tatarus_memory::{
    Action, Enforcement, EntryKey, ErasureCheck, Error, Guard, GuardConfig, Insert,
    MAX_DERIVED_FROM, MAX_SEARCH_ENTRIES, MemoryPath, MemoryRoute, Owner, Partition,
    PartitionTrust, Record, SCRATCHPAD_LIFETIME, Session, Source, Store, Unavailable,
};
use zeroize::Zeroizing;

#[derive(Default)]
struct TestStore {
    records: Mutex<BTreeMap<EntryKey, Record>>,
    reads: AtomicUsize,
    writes: AtomicUsize,
}

impl Store for TestStore {
    async fn get(&self, key: &EntryKey) -> Result<Option<Record>, Unavailable> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        Ok(self.records.lock().unwrap().get(key).map(|entry| Record {
            provenance: entry.provenance.clone(),
            text: entry.text.clone(),
        }))
    }

    async fn insert(&self, record: &Record) -> Result<Insert, Unavailable> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        let mut records = self.records.lock().unwrap();
        let key = record.provenance.key.clone();
        if let Some(original) = records.get(&key) {
            return Ok(Insert::Existing(Box::new(original.provenance.clone())));
        }
        records.insert(
            key,
            Record {
                provenance: record.provenance.clone(),
                text: record.text.clone(),
            },
        );
        Ok(Insert::Written)
    }
}

#[derive(Default)]
struct Gate {
    deny: AtomicBool,
    fail_taint: AtomicBool,
    taint: Mutex<Vec<(Txn, TaintFlags)>>,
    finish_at: Mutex<Option<(Arc<ManualClock>, UnixMillis)>>,
}

impl Enforcement for Gate {
    async fn current_taint(&self, session: &Session<'_>) -> Result<TaintView, Unavailable> {
        if self.fail_taint.load(Ordering::Relaxed) {
            return Err(Unavailable);
        }
        let flags = self
            .taint
            .lock()
            .unwrap()
            .iter()
            .filter(|(tree, _)| tree == session.tree)
            .fold(TaintFlags::CLEAN, |flags, (_, next)| flags.join(*next));
        Ok(TaintView::Known(flags))
    }

    fn permits(&self, _: &Session<'_>, _: &EntryKey, _: Action) -> Result<bool, Unavailable> {
        Ok(!self.deny.load(Ordering::Relaxed))
    }

    async fn raise_taint(&self, tree: &Txn, flags: TaintFlags) -> Result<(), Unavailable> {
        if self.fail_taint.load(Ordering::Relaxed) {
            return Err(Unavailable);
        }
        self.taint.lock().unwrap().push((tree.clone(), flags));
        if let Some((clock, now)) = self.finish_at.lock().unwrap().take() {
            clock.set(now);
        }
        Ok(())
    }
}

/// Journal double answering from authorised plans through the same
/// predicate the durable journal implements, or refusing outright.
#[derive(Default)]
struct TestJournal {
    plans: Mutex<Vec<Plan>>,
    unavailable: AtomicBool,
}

impl ErasureCheck for TestJournal {
    async fn blocks(
        &self,
        entry: &EntryKey,
        derived_from: &[EntryKey],
    ) -> Result<bool, Unavailable> {
        if self.unavailable.load(Ordering::Relaxed) {
            return Err(Unavailable);
        }
        Ok(self
            .plans
            .lock()
            .unwrap()
            .iter()
            .any(|plan| plan.blocks(entry, derived_from)))
    }
}

struct Rig {
    alice: Subject,
    groups: BTreeSet<GroupName>,
    key: EntryKey,
    actor: SpiffeId,
    tree: Txn,
    seed: SpotlightingSeed,
    detector: DetectorPin,
    clock: Arc<ManualClock>,
    store: TestStore,
    gate: Gate,
    journal: TestJournal,
}

impl Rig {
    fn new() -> Self {
        let alice = UserHandle::from_bytes([7; 8]);
        Self {
            alice: Subject::User(alice.clone()),
            groups: BTreeSet::from([GroupName::parse("operations").unwrap()]),
            key: EntryKey {
                partition: Partition {
                    tenant: Namespace::parse("finance").unwrap(),
                    store: BackendName::parse("memory").unwrap(),
                    domain: BackendName::parse("eu-internal").unwrap(),
                    owner: Owner::Personal(alice),
                    trust: PartitionTrust::Curated,
                },
                id: OperationId::from_random([1; 16]),
            },
            actor: SpiffeId::parse("spiffe://example.org/ns/finance/sa/agent").unwrap(),
            tree: Txn::from_random([2; 16]),
            seed: SpotlightingSeed::from_secret(&Secret::new(&[3; 32])),
            detector: DetectorPin::new("local", "1", "norm", 5_000, 8_000).unwrap(),
            clock: Arc::new(ManualClock::new(UnixMillis::from_secs(1_000))),
            store: TestStore::default(),
            gate: Gate::default(),
            journal: TestJournal::default(),
        }
    }

    fn session(&self) -> Session<'_> {
        Session {
            route: MemoryRoute {
                mode: tatarus_core::EnforcementMode::Gateway,
                path: MemoryPath::Remote,
                store: &self.key.partition.store,
            },
            tenant: &self.key.partition.tenant,
            domain: &self.key.partition.domain,
            subject: &self.alice,
            groups: &self.groups,
            actor: &self.actor,
            tree: &self.tree,
            taint: TaintView::Known(TaintFlags::CLEAN),
            sensitive_route: false,
            sensitive_memory_enabled: false,
            automatic_read: false,
            spotlight: &self.seed,
            turn: 1,
        }
    }

    fn guard(&self) -> Guard<'_, TestStore, Gate, TestJournal> {
        Guard::new(
            &self.store,
            &self.gate,
            &self.journal,
            self.clock.as_ref(),
            GuardConfig {
                detector: &self.detector,
                policy_digest: sha256(b"test policy"),
                curated_lifetime: Duration::from_secs(3_600),
                compliance_list: None,
            },
        )
    }

    fn scratch(&self) -> EntryKey {
        let mut entry = self.key.clone();
        entry.partition.trust = PartitionTrust::Scratchpad;
        entry
    }
}

fn source() -> Source {
    Source {
        tool: ToolName::parse("remember").unwrap(),
        model: None,
        zone: DataZone::Zone2,
        agent_output: false,
    }
}

#[tokio::test]
async fn tenant_domain_and_personal_scope_are_checked_before_storage() {
    let rig = Rig::new();
    let guard = rig.guard();
    let key = &rig.key;
    guard
        .write(&rig.session(), key.clone(), source(), "Monday review")
        .await
        .unwrap();

    let other_tenant = Namespace::parse("research").unwrap();
    let other_domain = BackendName::parse("us-internal").unwrap();
    let bob = Subject::User(UserHandle::from_bytes([8; 8]));
    let unauthorized = [
        Session {
            tenant: &other_tenant,
            ..rig.session()
        },
        Session {
            domain: &other_domain,
            ..rig.session()
        },
        Session {
            subject: &bob,
            ..rig.session()
        },
    ];
    for session in unauthorized {
        assert!(matches!(
            guard.read(&session, key).await,
            Err(Error::Hidden)
        ));
        assert!(matches!(
            guard
                .write(&session, key.clone(), source(), "Other note")
                .await,
            Err(Error::Denied)
        ));
    }
    assert_eq!(rig.store.reads.load(Ordering::Relaxed), 0);
    assert_eq!(rig.store.writes.load(Ordering::Relaxed), 1);
    let original = guard.read(&rig.session(), key).await.unwrap();
    assert_eq!(original.text.as_str(), "Monday review");
    assert_eq!(original.zone, DataZone::Zone2);
    assert!(rig.gate.taint.lock().unwrap().is_empty());
}

#[tokio::test]
async fn team_membership_allows_scratch_access_without_direct_curated_writes() {
    let rig = Rig::new();
    let guard = rig.guard();
    let mut key = rig.key.clone();
    key.partition.owner = Owner::Team(GroupName::parse("operations").unwrap());
    assert!(matches!(
        guard
            .write(&rig.session(), key.clone(), source(), "Shared note")
            .await,
        Err(Error::Denied)
    ));
    key.partition.trust = PartitionTrust::Scratchpad;
    guard
        .write(&rig.session(), key.clone(), source(), "Shared note")
        .await
        .unwrap();

    let groups = BTreeSet::new();
    let outsider = Session {
        groups: &groups,
        ..rig.session()
    };
    assert!(matches!(
        guard.read(&outsider, &key).await,
        Err(Error::Hidden)
    ));
    assert_eq!(rig.store.reads.load(Ordering::Relaxed), 0);
    assert_eq!(
        guard.read(&rig.session(), &key).await.unwrap().zone,
        DataZone::Zone3
    );
}

#[tokio::test]
async fn missing_taint_cannot_write_curated_and_scratch_reads_require_committed_taint() {
    let rig = Rig::new();
    let guard = rig.guard();
    let unverified = Session {
        taint: TaintView::Unknown,
        ..rig.session()
    };
    assert!(matches!(
        guard
            .write(&unverified, rig.key.clone(), source(), "Quick note")
            .await,
        Err(Error::Denied)
    ));
    let scratch = rig.scratch();
    let entry = guard
        .write(&unverified, scratch.clone(), source(), "Quick note")
        .await
        .unwrap();
    assert_eq!(entry.expires_at, entry.written_at.plus(SCRATCHPAD_LIFETIME));

    rig.gate.fail_taint.store(true, Ordering::Relaxed);
    assert!(matches!(
        guard.read(&rig.session(), &scratch).await,
        Err(Error::Unavailable(_))
    ));
    rig.gate.fail_taint.store(false, Ordering::Relaxed);
    let entry = guard.read(&rig.session(), &scratch).await.unwrap();
    assert_eq!(entry.zone, DataZone::Zone3);
    assert!(entry.text.starts_with("«TG:Z3:"));
    assert!(entry.text.contains("Quick note"));
    assert_eq!(
        rig.gate.taint.lock().unwrap().as_slice(),
        &[(
            rig.tree.clone(),
            TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            }
        )]
    );
}

#[tokio::test]
async fn a_clean_session_snapshot_cannot_outlive_a_scratch_read() {
    let rig = Rig::new();
    let guard = rig.guard();
    let session = rig.session();
    guard
        .write(&session, rig.scratch(), source(), "Remember this")
        .await
        .unwrap();
    let entry = guard.read(&session, &rig.scratch()).await.unwrap();
    assert_eq!(entry.zone, DataZone::Zone3);
    let before = rig.store.writes.load(Ordering::Relaxed);
    assert!(matches!(
        guard
            .write(&session, rig.key.clone(), source(), "Remember this")
            .await,
        Err(Error::Denied)
    ));
    assert_eq!(before, rig.store.writes.load(Ordering::Relaxed));
    assert!(!rig.store.records.lock().unwrap().contains_key(&rig.key));
    let another = Txn::from_random([9; 16]);
    guard
        .write(
            &Session {
                tree: &another,
                ..session
            },
            rig.key.clone(),
            source(),
            "Independent",
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn unconfirmed_live_taint_denies_a_clean_curated_write() {
    let rig = Rig::new();
    rig.gate.fail_taint.store(true, Ordering::Relaxed);
    assert!(matches!(
        rig.guard()
            .write(&rig.session(), rig.key.clone(), source(), "No write")
            .await,
        Err(Error::Unavailable(_))
    ));
    assert_eq!(rig.store.writes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn retries_preserve_original_expiry_and_reject_different_bytes() {
    let rig = Rig::new();
    let guard = rig.guard();
    let scratch = rig.scratch();
    let first = guard
        .write(&rig.session(), scratch.clone(), source(), "The first note")
        .await
        .unwrap();
    rig.clock.set(first.written_at.plus(Duration::from_secs(2)));
    let retry = guard
        .write(&rig.session(), scratch.clone(), source(), "The first note")
        .await
        .unwrap();
    assert_eq!(retry.expires_at, first.expires_at);
    assert!(matches!(
        guard
            .write(
                &rig.session(),
                scratch.clone(),
                source(),
                "Replacement note"
            )
            .await,
        Err(Error::Conflict)
    ));

    rig.clock.set(first.expires_at);
    assert!(matches!(
        guard.read(&rig.session(), &scratch).await,
        Err(Error::Hidden)
    ));
    assert!(matches!(
        guard
            .write(&rig.session(), scratch, source(), "The first note")
            .await,
        Err(Error::Conflict)
    ));
}

#[tokio::test]
async fn denied_routes_and_sensitive_content_never_write_to_the_store() {
    let rig = Rig::new();
    let guard = rig.guard();
    let sensitive = Session {
        sensitive_route: true,
        ..rig.session()
    };
    assert!(matches!(
        guard
            .write(&sensitive, rig.key.clone(), source(), "Internal note")
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        guard
            .write(
                &rig.session(),
                rig.scratch(),
                source(),
                "Contact user@example.test"
            )
            .await,
        Err(Error::Screened)
    ));

    rig.gate.deny.store(true, Ordering::Relaxed);
    assert!(matches!(
        guard
            .write(&rig.session(), rig.key.clone(), source(), "Internal note")
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        guard.read(&rig.session(), &rig.key).await,
        Err(Error::Hidden)
    ));
    assert_eq!(rig.store.writes.load(Ordering::Relaxed), 0);
    assert_eq!(rig.store.reads.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn search_drops_altered_and_wrong_store_chunks_and_labels_the_remainder() {
    let rig = Rig::new();
    let guard = rig.guard();
    let scratch = rig.scratch();
    guard
        .write(&rig.session(), scratch.clone(), source(), "Scratch note")
        .await
        .unwrap();
    guard
        .write(&rig.session(), rig.key.clone(), source(), "Curated note")
        .await
        .unwrap();
    rig.store
        .records
        .lock()
        .unwrap()
        .get_mut(&rig.key)
        .unwrap()
        .text = Zeroizing::new("Changed note".to_owned());
    let mut different_store = scratch.clone();
    different_store.partition.store = BackendName::parse("separate-store").unwrap();

    let result = guard
        .read_search(
            &rig.session(),
            &[
                scratch.clone(),
                different_store,
                rig.key.clone(),
                scratch.clone(),
            ],
        )
        .await
        .unwrap();
    assert_eq!(
        result
            .entries
            .iter()
            .map(|entry| &entry.key)
            .collect::<Vec<_>>(),
        [&scratch]
    );
    assert_eq!(result.zone, Some(DataZone::Zone3));
    assert!(matches!(
        guard
            .read_search(
                &rig.session(),
                &vec![scratch; MAX_SEARCH_ENTRIES.saturating_add(1)]
            )
            .await,
        Err(Error::Limit)
    ));
}

#[tokio::test]
async fn automatic_reads_do_not_reingest_a_trees_own_output() {
    let rig = Rig::new();
    let guard = rig.guard();
    let generated = Source {
        agent_output: true,
        ..source()
    };
    guard
        .write(&rig.session(), rig.key.clone(), generated, "Generated note")
        .await
        .unwrap();
    let auto_read = Session {
        automatic_read: true,
        ..rig.session()
    };
    assert!(matches!(
        guard.read(&auto_read, &rig.key).await,
        Err(Error::Hidden)
    ));
    let new_tree = Txn::from_random([4; 16]);
    let later = Session {
        tree: &new_tree,
        ..auto_read
    };
    assert_eq!(
        guard.read(&later, &rig.key).await.unwrap().text.as_str(),
        "Generated note"
    );
}

#[tokio::test]
async fn scratchpad_accepts_known_untrusted_content_but_never_an_authority_outage() {
    let rig = Rig::new();
    let guard = rig.guard();
    let session = rig.session();
    let scratch = rig.scratch();
    rig.gate.fail_taint.store(true, Ordering::Relaxed);
    assert!(matches!(
        guard
            .write(&session, scratch.clone(), source(), "Remember this")
            .await,
        Err(Error::Unavailable(_))
    ));
    assert_eq!(rig.store.writes.load(Ordering::Relaxed), 0);
    assert!(rig.store.records.lock().unwrap().is_empty());
    rig.gate.fail_taint.store(false, Ordering::Relaxed);
    rig.gate
        .raise_taint(
            session.tree,
            TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            },
        )
        .await
        .unwrap();
    let record = guard
        .write(&session, scratch, source(), "Remember this")
        .await
        .unwrap();
    assert_eq!(record.zone, DataZone::Zone3);
}

#[tokio::test]
async fn expired_content_is_withheld_after_the_taint_commit_and_at_search_release() {
    let rig = Rig::new();
    let guard = rig.guard();
    let session = rig.session();
    let scratch = rig.scratch();
    let curated = guard
        .write(&session, rig.key.clone(), source(), "Short retention")
        .await
        .unwrap();
    let note = guard
        .write(&session, scratch.clone(), source(), "Longer retention")
        .await
        .unwrap();

    *rig.gate.finish_at.lock().unwrap() = Some((rig.clock.clone(), curated.expires_at));
    let result = guard
        .read_search(&session, &[rig.key.clone(), scratch.clone()])
        .await
        .unwrap();
    assert_eq!(result.entries.len(), 1);
    assert_eq!(result.entries.first().unwrap().key, scratch);
    assert_eq!(result.zone, Some(DataZone::Zone3));

    *rig.gate.finish_at.lock().unwrap() = Some((rig.clock.clone(), note.expires_at));
    assert!(matches!(
        guard.read(&session, &scratch).await,
        Err(Error::Hidden)
    ));
    assert_eq!(rig.gate.taint.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn live_sensitive_data_needs_an_explicit_scratchpad_opt_in() {
    let rig = Rig::new();
    let guard = rig.guard();
    let session = rig.session();
    let scratch = rig.scratch();
    rig.gate
        .raise_taint(session.tree, TaintFlags::ALL)
        .await
        .unwrap();
    assert!(matches!(
        guard
            .write(&session, scratch.clone(), source(), "Restricted note")
            .await,
        Err(Error::Denied)
    ));
    assert_eq!(rig.store.writes.load(Ordering::Relaxed), 0);
    let opted_in = Session {
        sensitive_memory_enabled: true,
        ..session
    };
    let entry = guard
        .write(&opted_in, scratch, source(), "Restricted note")
        .await
        .unwrap();
    assert_eq!(entry.zone, DataZone::Zone3);
}

#[tokio::test]
async fn session_cannot_select_another_store_even_with_the_same_tenant_domain_and_owner() {
    let rig = Rig::new();
    let guard = rig.guard();
    let mut other = rig.key.clone();
    other.partition.store = BackendName::parse("other-store").unwrap();
    assert!(matches!(
        guard
            .write(&rig.session(), other.clone(), source(), "Quarterly review")
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        guard.read(&rig.session(), &other).await,
        Err(Error::Hidden)
    ));
    assert!(
        guard
            .read_search(&rig.session(), &[other])
            .await
            .unwrap()
            .entries
            .is_empty()
    );
    assert_eq!(rig.store.reads.load(Ordering::Relaxed), 0);
    assert_eq!(rig.store.writes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn only_the_enforcement_point_for_this_memory_path_can_reach_storage() {
    use MemoryPath::{InProcess, NativeDriver, Remote};
    use tatarus_core::EnforcementMode::{
        BoundarySidecar, CooperativeSidecar, Gateway, Middleware, ToolHook,
    };
    for mode in [
        Gateway,
        BoundarySidecar,
        CooperativeSidecar,
        Middleware,
        ToolHook,
    ] {
        for path in [Remote, InProcess, NativeDriver] {
            let rig = Rig::new();
            let guard = rig.guard();
            let mut session = rig.session();
            session.route.mode = mode;
            session.route.path = path;
            let key = &rig.key;
            let write = guard
                .write(&session, key.clone(), source(), "Quarterly review")
                .await;
            let read = guard.read(&session, key).await;
            let search = guard
                .read_search(&session, std::slice::from_ref(key))
                .await
                .unwrap();
            let permitted = matches!(
                (mode, path),
                (Gateway | BoundarySidecar, Remote) | (Middleware, InProcess | NativeDriver)
            );
            if permitted {
                write.unwrap();
                assert_eq!(read.unwrap().text.as_str(), "Quarterly review");
                assert_eq!(search.entries.len(), 1);
                assert_eq!(
                    rig.store
                        .records
                        .lock()
                        .unwrap()
                        .get(key)
                        .unwrap()
                        .text
                        .as_str(),
                    "Quarterly review"
                );
            } else {
                assert!(matches!(write, Err(Error::Denied)));
                assert!(matches!(read, Err(Error::Hidden)));
                assert!(search.entries.is_empty());
                assert!(rig.store.records.lock().unwrap().is_empty());
            }
            assert_eq!(
                rig.store.writes.load(Ordering::Relaxed),
                usize::from(permitted)
            );
            assert_eq!(
                rig.store.reads.load(Ordering::Relaxed),
                if permitted { 2 } else { 0 }
            );
        }
    }
}

fn derived_key(rig: &Rig, byte: u8) -> EntryKey {
    EntryKey {
        id: OperationId::from_random([byte; 16]),
        ..rig.key.clone()
    }
}

fn erase_writes(rig: &Rig, partition: Partition, ids: &[EntryKey]) {
    let plan = Plan::new(
        OperationId::from_random([200; 16]),
        rig.key.partition.tenant.clone(),
        UserHandle::from_bytes([7; 8]),
        vec![Target {
            partition,
            selector: Selector::Writes(ids.iter().map(|key| key.id.clone()).collect()),
            backups_expire_at: UnixMillis::from_secs(9_999),
        }],
    )
    .unwrap();
    rig.journal.plans.lock().unwrap().push(plan);
}

#[tokio::test]
async fn pre_lineage_promotion_carries_the_scratchpad_source_into_later_copies() {
    let rig = Rig::new();
    let guard = rig.guard();
    let session = rig.session();
    let mut scratchpad = derived_key(&rig, 13);
    scratchpad.partition.trust = PartitionTrust::Scratchpad;
    let promoted = rig.key.clone();
    let copy = derived_key(&rig, 14);
    guard
        .write(&session, promoted.clone(), source(), "Reviewed note")
        .await
        .unwrap();
    // Model the authenticated promotion metadata present before derived_from existed.
    {
        let mut records = rig.store.records.lock().unwrap();
        let saved = &mut records.get_mut(&promoted).unwrap().provenance;
        assert!(saved.derived_from.is_empty());
        saved.promotion = Some(tatarus_memory::PromotionProvenance {
            source: scratchpad.clone(),
            source_revision: sha256(b"revision"),
            ticket: tatarus_core::TicketId::from_random([1; 16]),
            approval_digest: sha256(b"approval"),
            approver: UserHandle::from_bytes([7; 8]),
        });
    }
    let provenance = guard
        .write_derived(
            &session,
            copy.clone(),
            source(),
            "Copy",
            std::slice::from_ref(&promoted),
        )
        .await
        .unwrap();
    assert!(provenance.derived_from.contains(&scratchpad));
    assert!(provenance.derived_from.contains(&promoted));
    erase_writes(&rig, scratchpad.partition.clone(), &[scratchpad]);
    assert!(matches!(
        guard.read(&session, &promoted).await,
        Err(Error::Hidden)
    ));
    assert!(matches!(
        guard.read(&session, &copy).await,
        Err(Error::Hidden)
    ));
    assert!(
        guard
            .read_search(&session, &[promoted, copy])
            .await
            .unwrap()
            .entries
            .is_empty()
    );
}

#[tokio::test]
async fn derived_record_of_erased_write_is_hidden_on_read_and_search() {
    let rig = Rig::new();
    let guard = rig.guard();
    let session = rig.session();
    let origin = rig.key.clone();
    let derived = derived_key(&rig, 11);
    let grandchild = derived_key(&rig, 12);
    guard
        .write(&session, origin.clone(), source(), "Origin note")
        .await
        .unwrap();
    let recorded = guard
        .write_derived(
            &session,
            derived.clone(),
            source(),
            "Derived note",
            std::slice::from_ref(&origin),
        )
        .await
        .unwrap();
    assert_eq!(
        recorded.derived_from.as_slice(),
        std::slice::from_ref(&origin)
    );
    let recorded = guard
        .write_derived(
            &session,
            grandchild.clone(),
            source(),
            "Second generation",
            std::slice::from_ref(&derived),
        )
        .await
        .unwrap();
    // The closure is transitive: erasing the origin must hide both.
    assert_eq!(recorded.derived_from.len(), 2);
    assert!(recorded.derived_from.contains(&origin));
    assert!(recorded.derived_from.contains(&derived));
    assert_eq!(
        guard
            .read(&session, &grandchild)
            .await
            .unwrap()
            .text
            .as_str(),
        "Second generation"
    );

    erase_writes(
        &rig,
        origin.partition.clone(),
        std::slice::from_ref(&origin),
    );
    for key in [&origin, &derived, &grandchild] {
        assert!(matches!(
            guard.read(&session, key).await,
            Err(Error::Hidden)
        ));
    }
    let result = guard
        .read_search(&session, &[derived, grandchild])
        .await
        .unwrap();
    assert!(result.entries.is_empty());
    assert_eq!(result.zone, None);
}

#[tokio::test]
async fn personal_partition_erasure_blocks_derived_records_in_other_partitions() {
    let rig = Rig::new();
    let guard = rig.guard();
    let session = rig.session();
    let origin = rig.scratch();
    let mut derived = derived_key(&rig, 21);
    derived.partition.owner = Owner::Team(GroupName::parse("operations").unwrap());
    derived.partition.trust = PartitionTrust::Scratchpad;
    guard
        .write(&session, origin.clone(), source(), "Personal scratch")
        .await
        .unwrap();
    guard
        .write_derived(
            &session,
            derived.clone(),
            source(),
            "Team copy",
            std::slice::from_ref(&origin),
        )
        .await
        .unwrap();
    assert!(guard.read(&session, &derived).await.is_ok());

    let plan = Plan::new(
        OperationId::from_random([201; 16]),
        rig.key.partition.tenant.clone(),
        UserHandle::from_bytes([7; 8]),
        vec![Target {
            partition: origin.partition.clone(),
            selector: Selector::PersonalPartition,
            backups_expire_at: UnixMillis::from_secs(9_999),
        }],
    )
    .unwrap();
    rig.journal.plans.lock().unwrap().push(plan);
    assert!(matches!(
        guard.read(&session, &derived).await,
        Err(Error::Hidden)
    ));
    assert!(
        guard
            .read_search(&session, std::slice::from_ref(&derived))
            .await
            .unwrap()
            .entries
            .is_empty()
    );
}

#[tokio::test]
async fn erasure_journal_unavailable_fails_closed() {
    let rig = Rig::new();
    let guard = rig.guard();
    let session = rig.session();
    let origin = rig.key.clone();
    let derived = derived_key(&rig, 31);
    guard
        .write(&session, origin.clone(), source(), "Origin note")
        .await
        .unwrap();
    guard
        .write_derived(
            &session,
            derived.clone(),
            source(),
            "Derived note",
            std::slice::from_ref(&origin),
        )
        .await
        .unwrap();

    rig.journal.unavailable.store(true, Ordering::Relaxed);
    assert!(matches!(
        guard.read(&session, &derived).await,
        Err(Error::Unavailable(_))
    ));
    assert!(matches!(
        guard.read(&session, &origin).await,
        Err(Error::Unavailable(_))
    ));
    assert!(matches!(
        guard
            .read_search(&session, std::slice::from_ref(&derived))
            .await,
        Err(Error::Unavailable(_))
    ));
    let writes = rig.store.writes.load(Ordering::Relaxed);
    assert!(matches!(
        guard
            .write_derived(
                &session,
                derived_key(&rig, 32),
                source(),
                "Another copy",
                std::slice::from_ref(&origin),
            )
            .await,
        Err(Error::Unavailable(_))
    ));
    assert_eq!(rig.store.writes.load(Ordering::Relaxed), writes);
}

#[tokio::test]
async fn write_derived_from_tombstoned_origin_is_refused() {
    let rig = Rig::new();
    let guard = rig.guard();
    let session = rig.session();
    let origin = rig.key.clone();
    guard
        .write(&session, origin.clone(), source(), "Origin note")
        .await
        .unwrap();
    erase_writes(
        &rig,
        origin.partition.clone(),
        std::slice::from_ref(&origin),
    );

    let derived = derived_key(&rig, 41);
    assert!(matches!(
        guard
            .write_derived(
                &session,
                derived.clone(),
                source(),
                "Resurrected copy",
                std::slice::from_ref(&origin),
            )
            .await,
        Err(Error::Denied)
    ));
    assert!(!rig.store.records.lock().unwrap().contains_key(&derived));
    // A tombstoned key itself cannot be rewritten either.
    assert!(matches!(
        guard.write(&session, origin, source(), "Origin note").await,
        Err(Error::Denied)
    ));
}

#[tokio::test]
async fn cyclic_oversized_and_foreign_lineage_is_refused_at_write() {
    let rig = Rig::new();
    let guard = rig.guard();
    let session = rig.session();
    let origin = rig.key.clone();
    guard
        .write(&session, origin.clone(), source(), "Origin note")
        .await
        .unwrap();
    let derived = derived_key(&rig, 51);

    // Self-derivation is a cycle of length one.
    assert!(matches!(
        guard
            .write_derived(
                &session,
                derived.clone(),
                source(),
                "Copy",
                std::slice::from_ref(&derived),
            )
            .await,
        Err(Error::Denied)
    ));
    // A missing origin cannot establish lineage.
    assert!(matches!(
        guard
            .write_derived(
                &session,
                derived.clone(),
                source(),
                "Copy",
                &[derived_key(&rig, 52)],
            )
            .await,
        Err(Error::Denied)
    ));
    // Cross-tenant and cross-store origins are refused, not recorded.
    let mut foreign = origin.clone();
    foreign.partition.tenant = Namespace::parse("research").unwrap();
    assert!(matches!(
        guard
            .write_derived(&session, derived.clone(), source(), "Copy", &[foreign])
            .await,
        Err(Error::Denied)
    ));
    let mut other_store = origin.clone();
    other_store.partition.store = BackendName::parse("other-store").unwrap();
    assert!(matches!(
        guard
            .write_derived(&session, derived.clone(), source(), "Copy", &[other_store])
            .await,
        Err(Error::Denied)
    ));
    // More direct origins than the bound.
    let many: Vec<_> = (0..=MAX_DERIVED_FROM)
        .map(|index| derived_key(&rig, u8::try_from(index).unwrap().saturating_add(60)))
        .collect();
    assert!(matches!(
        guard
            .write_derived(&session, derived.clone(), source(), "Copy", &many)
            .await,
        Err(Error::Limit)
    ));
    // A closure that expands past the bound: an origin already carrying a
    // full lineage cannot be derived from again.
    let mut full = rig
        .store
        .records
        .lock()
        .unwrap()
        .get(&origin)
        .unwrap()
        .provenance
        .clone();
    full.derived_from = (0..MAX_DERIVED_FROM)
        .map(|index| derived_key(&rig, u8::try_from(index).unwrap().saturating_add(100)))
        .collect();
    full.derived_from.sort();
    rig.store
        .records
        .lock()
        .unwrap()
        .get_mut(&origin)
        .unwrap()
        .provenance = full;
    assert!(matches!(
        guard
            .write_derived(
                &session,
                derived,
                source(),
                "Copy",
                std::slice::from_ref(&origin),
            )
            .await,
        Err(Error::Limit)
    ));
}

#[tokio::test]
async fn curated_derivation_from_scratchpad_origin_needs_promotion_not_derivation() {
    let rig = Rig::new();
    let guard = rig.guard();
    let session = rig.session();
    let origin = rig.scratch();
    guard
        .write(&session, origin.clone(), source(), "Scratch origin")
        .await
        .unwrap();
    assert!(matches!(
        guard
            .write_derived(
                &session,
                derived_key(&rig, 71),
                source(),
                "Scratch origin",
                std::slice::from_ref(&origin),
            )
            .await,
        Err(Error::Denied)
    ));
}

#[tokio::test]
async fn promotion_preview_tracks_text_while_arguments_bind_revision_and_destination() {
    use tatarus_approval::PreviewBinding;
    use tatarus_memory::PromotionBinding;

    let rig = Rig::new();
    let guard = rig.guard();
    let scratch = rig.scratch();
    let destination = derived_key(&rig, 21);
    guard
        .write(&rig.session(), scratch.clone(), source(), "Reviewed note")
        .await
        .unwrap();
    let mut record = rig.store.get(&scratch).await.unwrap().unwrap();
    let first = PromotionBinding::for_record(&record, &destination).unwrap();
    let expected = PreviewBinding::Digest {
        digest: sha256(br#"{"text":"Reviewed note"}"#),
        enforced_at_commit: true,
    };
    assert!(first.preview == expected);

    let retry = PromotionBinding::for_record(&record, &destination).unwrap();
    assert!(retry.arguments == first.arguments);
    assert!(retry.preview == first.preview);
    let other = derived_key(&rig, 22);
    let moved = PromotionBinding::for_record(&record, &other).unwrap();
    assert!(moved.arguments != first.arguments);
    assert!(moved.preview == first.preview);

    // Reissue the same text with a shorter retention period.
    let expiry = record.provenance.expires_at;
    record.provenance.expires_at = expiry.minus(Duration::from_secs(1));
    let revised = PromotionBinding::for_record(&record, &destination).unwrap();
    assert!(revised.arguments != first.arguments);
    assert!(revised.preview == first.preview);

    // An incomplete refresh must never preview text against the old digest.
    record.text.push('!');
    assert!(matches!(
        PromotionBinding::for_record(&record, &destination),
        Err(Error::Hidden)
    ));
    record.provenance.digest = sha256(record.text.as_bytes());
    let refreshed = PromotionBinding::for_record(&record, &destination).unwrap();
    assert!(refreshed.preview != revised.preview);
    assert!(refreshed.arguments != revised.arguments);
}
