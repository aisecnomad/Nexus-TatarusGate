//! Erasure ordering and failure recovery at the coordinator entry point.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::sync::Mutex;

use tatarus_core::{
    BackendName, GroupName, Namespace, OperationId, Sha256Digest, UnixMillis, UserHandle,
};
use tatarus_memory::erasure::{
    Attempt, Authorize, Error, Journal, Outcome, Plan, Preparation, Presence, Provider, Selector,
    Target, erase,
};
use tatarus_memory::{EntryKey, Owner, Partition, PartitionTrust, Unavailable};

const BACKUPS_END: UnixMillis = UnixMillis::from_secs(100);

fn ns() -> Namespace {
    Namespace::parse("finance").unwrap()
}
fn person() -> UserHandle {
    UserHandle::from_bytes([1; 8])
}
fn operation() -> OperationId {
    OperationId::from_random([2; 16])
}

fn target(name: &str, selector: Selector) -> Target {
    Target {
        partition: Partition {
            tenant: ns(),
            domain: BackendName::parse("domestic").unwrap(),
            store: BackendName::parse(name).unwrap(),
            owner: Owner::Personal(person()),
            trust: PartitionTrust::Scratchpad,
        },
        selector,
        backups_expire_at: BACKUPS_END,
    }
}

fn plan() -> Plan {
    Plan::new(
        operation(),
        ns(),
        person(),
        vec![
            target("provider-a", Selector::PersonalPartition),
            target("provider-b", Selector::PersonalPartition),
        ],
    )
    .unwrap()
}

#[derive(Default)]
struct Rig {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    deny: bool,
    hold: bool,
    hold_after_read: bool,
    unavailable: bool,
    complete: bool,
    tombstone: Option<Sha256Digest>,
    deferred: bool,
    events: Vec<&'static str>,
}

impl Authorize for Rig {
    fn permits(&self, _: &Plan) -> Result<bool, Unavailable> {
        Ok(!self.state.lock().unwrap().deny)
    }
}

impl Journal for Rig {
    async fn prepare(&self, _: &Plan, digest: Sha256Digest) -> Result<Preparation, Unavailable> {
        let mut state = self.state.lock().unwrap();
        if state.unavailable || state.tombstone.is_some_and(|prior| prior != digest) {
            return Err(Unavailable);
        }
        if state.hold {
            return Ok(Preparation::LegalHold);
        }
        if state.complete {
            return Ok(Preparation::Complete);
        }
        state.tombstone = Some(digest);
        state.events.push("tombstone");
        Ok(Preparation::Ready)
    }

    async fn may_attempt(
        &self,
        _: &Plan,
        _: &Target,
        digest: Sha256Digest,
    ) -> Result<Preparation, Unavailable> {
        let state = self.state.lock().unwrap();
        if state.tombstone != Some(digest) {
            return Err(Unavailable);
        }
        if state.complete {
            return Ok(Preparation::Complete);
        }
        Ok(if state.hold {
            Preparation::LegalHold
        } else {
            Preparation::Ready
        })
    }

    async fn complete(&self, _: &Plan, digest: Sha256Digest) -> Result<(), Unavailable> {
        let mut state = self.state.lock().unwrap();
        if state.tombstone != Some(digest) || state.hold {
            return Err(Unavailable);
        }
        state.complete = true;
        state.events.push("complete");
        Ok(())
    }
}

impl Provider for Rig {
    async fn delete(&self, attempt: &Attempt<'_>) -> Result<(), Unavailable> {
        let mut state = self.state.lock().unwrap();
        assert_eq!(state.tombstone, Some(attempt.digest()));
        assert_eq!(attempt.plan().id(), &operation());
        assert!(!state.hold);
        state.events.push("delete");
        if state.deferred && attempt.target().partition.store.as_str() == "provider-b" {
            return Ok(());
        }
        // A timeout carries no information about whether the provider committed.
        Err(Unavailable)
    }

    async fn read_back(&self, attempt: &Attempt<'_>) -> Result<Presence, Unavailable> {
        let mut state = self.state.lock().unwrap();
        state.events.push("read-back");
        if state.hold_after_read {
            state.hold_after_read = false;
            state.hold = true;
        }
        if state.deferred && attempt.target().partition.store.as_str() == "provider-b" {
            return Ok(Presence::Present);
        }
        Ok(Presence::Absent)
    }
}

#[tokio::test]
async fn erasure_waits_for_a_direct_read_from_every_provider() {
    let rig = Rig::default();
    let plan = plan();
    rig.state.lock().unwrap().deferred = true;
    let result = erase(&plan, &rig, &rig, &rig).await.unwrap();
    assert_eq!(
        result,
        Outcome::Pending(BTreeSet::from([BackendName::parse("provider-b").unwrap()]))
    );
    assert_eq!(
        rig.state.lock().unwrap().events,
        ["tombstone", "delete", "read-back", "delete", "read-back"]
    );
    assert_eq!(plan.retain_until(), BACKUPS_END);

    rig.state.lock().unwrap().deferred = false;
    assert_eq!(erase(&plan, &rig, &rig, &rig).await, Ok(Outcome::Complete));
    let count = rig.state.lock().unwrap().events.len();
    assert_eq!(erase(&plan, &rig, &rig, &rig).await, Ok(Outcome::Complete));
    assert_eq!(rig.state.lock().unwrap().events.len(), count);
}

#[tokio::test]
async fn legal_holds_and_missing_durable_tombstones_prevent_provider_mutation() {
    let rig = Rig::default();
    let plan = plan();
    rig.state.lock().unwrap().hold = true;
    assert_eq!(erase(&plan, &rig, &rig, &rig).await, Ok(Outcome::LegalHold));
    rig.state.lock().unwrap().hold = false;
    rig.state.lock().unwrap().unavailable = true;
    assert_eq!(
        erase(&plan, &rig, &rig, &rig).await,
        Err(Error::Unavailable(Unavailable))
    );
    rig.state.lock().unwrap().deny = true;
    assert_eq!(erase(&plan, &rig, &rig, &rig).await, Err(Error::Denied));
    assert!(rig.state.lock().unwrap().events.is_empty());
}

#[test]
fn derived_records_are_hidden_without_deleting_an_unrelated_team_entry() {
    let original = OperationId::from_random([7; 16]);
    let mut shared = target(
        "provider-a",
        Selector::Writes(BTreeSet::from([original.clone()])),
    );
    shared.partition.owner = Owner::Team(GroupName::parse("team-a").unwrap());
    let original = EntryKey {
        partition: shared.partition.clone(),
        id: original,
    };
    let another = EntryKey {
        partition: shared.partition.clone(),
        id: OperationId::from_random([8; 16]),
    };
    let plan = Plan::new(operation(), ns(), person(), vec![shared.clone()]).unwrap();
    assert!(plan.blocks(&original, &[]));
    assert!(plan.blocks(&another, &[original]));
    assert!(!plan.blocks(&another, &[]));
    assert!(matches!(
        Plan::new(
            operation(),
            ns(),
            person(),
            vec![Target {
                selector: Selector::PersonalPartition,
                ..shared.clone()
            }]
        ),
        Err(Error::Scope)
    ));
    assert!(matches!(
        Plan::new(
            operation(),
            Namespace::parse("product").unwrap(),
            person(),
            vec![shared]
        ),
        Err(Error::Scope)
    ));
}

#[test]
fn key_inventory_is_total_bounded_and_contains_only_approved_partitions() {
    use std::collections::BTreeMap;

    use tatarus_core::KeyId;
    use tatarus_memory::erasure::CustodyPlan;

    let a = target("provider-a", Selector::PersonalPartition).partition;
    let b = target("provider-b", Selector::PersonalPartition).partition;
    let c = target("provider-c", Selector::PersonalPartition).partition;
    let version = BTreeSet::from([KeyId::parse("key-v1").unwrap()]);
    let mut entries = BTreeMap::from([(a, version.clone())]);
    assert!(matches!(
        CustodyPlan::new(plan(), entries.clone()),
        Err(Error::Scope)
    ));
    entries.insert(c.clone(), version.clone());
    assert!(matches!(
        CustodyPlan::new(plan(), entries.clone()),
        Err(Error::Scope)
    ));
    entries.remove(&c);
    entries.insert(b.clone(), BTreeSet::new());
    assert!(matches!(
        CustodyPlan::new(plan(), entries.clone()),
        Err(Error::Scope)
    ));
    entries.insert(
        b.clone(),
        (0..65)
            .map(|n| KeyId::parse(&format!("version-{n}")).unwrap())
            .collect(),
    );
    assert!(matches!(
        CustodyPlan::new(plan(), entries.clone()),
        Err(Error::Scope)
    ));
    entries.insert(b, version);
    // Every target has a valid inventory. Only the extra partition is wrong.
    let mut surplus = entries.clone();
    surplus.insert(c, BTreeSet::from([KeyId::parse("other-key").unwrap()]));
    assert!(matches!(
        CustodyPlan::new(plan(), surplus),
        Err(Error::Scope)
    ));
    assert!(CustodyPlan::new(plan(), entries).is_ok());
}

#[tokio::test]
async fn a_hold_between_providers_pauses_the_same_durable_plan_until_release() {
    let rig = Rig::default();
    let plan = plan();
    let digest = plan.digest().unwrap();
    rig.state.lock().unwrap().hold_after_read = true;
    assert_eq!(erase(&plan, &rig, &rig, &rig).await, Ok(Outcome::LegalHold));
    {
        let mut state = rig.state.lock().unwrap();
        assert_eq!(state.events, ["tombstone", "delete", "read-back"]);
        assert_eq!(state.tombstone, Some(digest));
        assert!(!state.complete);
        state.hold = false;
    }
    assert_eq!(erase(&plan, &rig, &rig, &rig).await, Ok(Outcome::Complete));
    let state = rig.state.lock().unwrap();
    assert_eq!(state.tombstone, Some(digest));
    assert!(state.complete);
    assert!(state.events.ends_with(&["delete", "read-back", "complete"]));
}

#[test]
fn plan_order_is_stable_and_retention_covers_the_last_backup() {
    let first = target("provider-a", Selector::PersonalPartition);
    let mut last = target("provider-b", Selector::PersonalPartition);
    last.backups_expire_at = UnixMillis::from_secs(300);
    let reversed = vec![last.clone(), first.clone()];
    let ordered = vec![first, last];
    let a = Plan::new(operation(), ns(), person(), reversed).unwrap();
    let b = Plan::new(operation(), ns(), person(), ordered).unwrap();
    assert_eq!(a.tenant(), &ns());
    assert_eq!(a.subject(), &person());
    assert_eq!(a.retain_until(), UnixMillis::from_secs(300));
    assert_eq!(a.digest().unwrap(), b.digest().unwrap());
    assert_ne!(a.digest().unwrap(), plan().digest().unwrap());
}
