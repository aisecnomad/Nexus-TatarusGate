//! Exercise the managed coordinator using the real journal, holds, encrypted
//! native store and signed receipts. Only the remote APIs are fixtures.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use crate::erasure::{
    Attempt, AuthorizeCustody, CUSTODY_SCHEMA, CustodyPlan, Error, KeyCustody, Outcome, Plan,
    PostgresErasure, Presence, Provider, Retirement, Selector, Target,
};
use crate::postgres::PostgresStore;
use crate::{EntryKey, Insert, Owner, Record, Store, Unavailable};
use tatarus_core::{BackendName, KeyId, OperationId, Sha256Digest, SpiffeId, Subject, UserHandle};
use tatarus_crypto::{Secret, SignatureAlgorithm, SigningKey, aead::SealingKey, sha256};
use tatarus_net::IdentitySource;

use super::{DATABASE, Database, Keys, WRITER, connect_eraser, holds};

struct Approval(Sha256Digest);

impl AuthorizeCustody for Approval {
    fn permits(&self, _: &CustodyPlan, digest: Sha256Digest) -> Result<bool, Unavailable> {
        Ok(self.0 == digest)
    }
}

struct Managed {
    record: Mutex<Option<Vec<u8>>>,
    lagging: AtomicBool,
    readable: AtomicBool,
    calls: AtomicUsize,
}

impl Provider for &Managed {
    async fn delete(&self, attempt: &Attempt<'_>) -> Result<(), Unavailable> {
        assert_eq!(attempt.target().partition.store.as_str(), "managed");
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.lagging.load(Ordering::SeqCst) {
            return Ok(());
        }
        *self.record.lock().unwrap() = None;
        Err(Unavailable) // Committed but the response was lost.
    }

    async fn read_back(&self, _: &Attempt<'_>) -> Result<Presence, Unavailable> {
        if !self.readable.load(Ordering::SeqCst) {
            return Err(Unavailable);
        }
        Ok(if self.record.lock().unwrap().is_some() {
            Presence::Present
        } else {
            Presence::Absent
        })
    }
}

struct Manager {
    active: Mutex<BTreeMap<KeyId, Secret<32>>>,
    retired: Mutex<BTreeSet<Vec<u8>>>,
    destructions: AtomicUsize,
    signer: SigningKey,
    wrong_receipt: AtomicBool,
}

impl KeyCustody for &Manager {
    async fn exclusive(&self, item: &Retirement<'_>) -> Result<bool, Unavailable> {
        let active = self.active.lock().unwrap();
        Ok(item.versions().iter().all(|id| active.contains_key(id)))
    }

    async fn destroy(&self, item: &Retirement<'_>) -> Result<(), Unavailable> {
        self.destructions.fetch_add(1, Ordering::SeqCst);
        let mut active = self.active.lock().unwrap();
        if !item.versions().iter().all(|id| active.contains_key(id)) {
            return Err(Unavailable);
        }
        for version in item.versions() {
            drop(active.remove(version));
        }
        self.retired.lock().unwrap().insert(item.statement()?);
        Err(Unavailable) // The independent signed evidence must resolve this.
    }

    async fn proof(&self, item: &Retirement<'_>) -> Result<Vec<u8>, Unavailable> {
        assert!(
            item.versions()
                .is_disjoint(&self.active.lock().unwrap().keys().cloned().collect())
        );
        let mut statement = item.statement()?;
        if !self.retired.lock().unwrap().contains(&statement) {
            return Err(Unavailable);
        }
        if self.wrong_receipt.load(Ordering::SeqCst) {
            statement.push(0);
        }
        Ok(self.signer.sign(&statement).unwrap())
    }
}

pub(super) async fn exercise(
    db: &Database,
    source: &Arc<IdentitySource>,
    server: &SpiffeId,
    reader: &PostgresStore<Keys>,
    mut record: Record,
    eraser: PostgresErasure,
) {
    db.sql(DATABASE, CUSTODY_SCHEMA);
    db.sql(
        DATABASE,
        "GRANT INSERT, SELECT ON tatarus_memory.retirement TO tatarus_eraser",
    );
    let native_version = KeyId::parse("dedicated-v1").unwrap();
    let native_key = Secret::random().unwrap();
    let writer = PostgresStore::connect(
        source.clone(),
        server.clone(),
        db.address,
        DATABASE,
        WRITER,
        Keys {
            id: native_version.clone(),
            key: SealingKey::new(&native_key).unwrap(),
        },
    )
    .await
    .unwrap();
    let owner = UserHandle::from_bytes([44; 8]);
    record.provenance.writer = Subject::User(owner.clone());
    record.provenance.key.partition.owner = Owner::Personal(owner.clone());
    record.provenance.key.id = OperationId::from_random([43; 16]);
    assert!(matches!(writer.insert(&record).await, Ok(Insert::Written)));
    record.provenance.key.id = OperationId::from_random([44; 16]);
    assert!(matches!(writer.insert(&record).await, Ok(Insert::Written)));
    let native = record.provenance.key.partition.clone();
    let mut remote = native.clone();
    remote.store = BackendName::parse("managed").unwrap();
    let key = EntryKey {
        partition: remote.clone(),
        id: record.provenance.key.id.clone(),
    };
    let target = |partition, selector| Target {
        partition,
        selector,
        backups_expire_at: record.provenance.expires_at,
    };
    let make = |native_selector, remote_version: &str, extra_version: Option<KeyId>| {
        let mut versions = BTreeSet::from([native_version.clone()]);
        versions.extend(extra_version);
        CustodyPlan::new(
            Plan::new(
                OperationId::from_random([45; 16]),
                native.tenant.clone(),
                owner.clone(),
                vec![
                    target(native.clone(), native_selector),
                    target(remote.clone(), Selector::PersonalPartition),
                ],
            )
            .unwrap(),
            BTreeMap::from([
                (native.clone(), versions),
                (
                    remote.clone(),
                    BTreeSet::from([
                        KeyId::parse(remote_version).unwrap(),
                        KeyId::parse("backup-only").unwrap(),
                    ]),
                ),
            ]),
        )
        .unwrap()
    };
    let plan = make(Selector::PersonalPartition, "remote-1", None);
    let remote_key = Secret::random().unwrap();
    let ciphertext = SealingKey::new(&remote_key)
        .unwrap()
        .seal(b"disposable provider", record.text.as_bytes())
        .unwrap();
    let provider = Managed {
        record: Mutex::new(Some(ciphertext)),
        lagging: AtomicBool::new(true),
        readable: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    };
    let manager = Manager {
        active: Mutex::new(BTreeMap::from([
            (native_version.clone(), native_key),
            (KeyId::parse("remote-1").unwrap(), remote_key),
            (
                KeyId::parse("backup-only").unwrap(),
                Secret::random().unwrap(),
            ),
        ])),
        retired: Mutex::new(BTreeSet::new()),
        destructions: AtomicUsize::new(0),
        signer: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
        wrong_receipt: AtomicBool::new(false),
    };
    let configured = |session: PostgresErasure, domain: BackendName| {
        session
            .with_custody(
                BTreeMap::from([(
                    (remote.tenant.clone(), domain, remote.store.clone()),
                    &provider,
                )]),
                &manager,
                manager.signer.public_key(),
            )
            .unwrap()
    };
    let blocked = configured(eraser, BackendName::parse("other").unwrap());
    assert_eq!(blocked.digest(&plan), Err(Error::Scope));
    drop(blocked);
    let service = configured(
        connect_eraser(source, server, db).await,
        remote.domain.clone(),
    );
    let approval = Approval(service.digest(&plan).unwrap());
    assert_eq!(
        service.erase(&plan, &Approval(sha256(b"other"))).await,
        Err(Error::Denied)
    );
    // An origin and its copy use separate partitions and keys. Omitting
    // the copy must fail before tombstones or key retirements commit.
    let source_version = KeyId::parse("source-only").unwrap();
    let source_store = PostgresStore::connect(
        source.clone(),
        server.clone(),
        db.address,
        DATABASE,
        WRITER,
        Keys {
            id: source_version.clone(),
            key: SealingKey::new(&Secret::random().unwrap()).unwrap(),
        },
    )
    .await
    .unwrap();
    let mut linked = Record {
        provenance: record.provenance.clone(),
        text: record.text.clone(),
    };
    linked.provenance.key.partition.domain = BackendName::parse("other-domain").unwrap();
    let source_partition = linked.provenance.key.partition.clone();
    assert!(matches!(
        source_store.insert(&linked).await,
        Ok(Insert::Written)
    ));
    let source_key = linked.provenance.key.clone();
    linked.provenance.derived_from.push(source_key.clone());
    linked.provenance.key.partition.trust = crate::PartitionTrust::Scratchpad;
    linked.provenance.zone = tatarus_core::DataZone::Zone3;
    assert!(matches!(reader.insert(&linked).await, Ok(Insert::Written)));
    let omitted = CustodyPlan::new(
        Plan::new(
            OperationId::from_random([69; 16]),
            native.tenant.clone(),
            owner.clone(),
            vec![target(
                source_partition.clone(),
                Selector::PersonalPartition,
            )],
        )
        .unwrap(),
        BTreeMap::from([(source_partition, BTreeSet::from([source_version]))]),
    )
    .unwrap();
    let omitted_approval = Approval(service.digest(&omitted).unwrap());
    assert_eq!(
        service.erase(&omitted, &omitted_approval).await,
        Err(Error::Scope)
    );
    assert_eq!(manager.destructions.load(Ordering::SeqCst), 0);
    assert!(source_store.get(&source_key).await.unwrap().is_some());
    assert!(reader.get(&linked.provenance.key).await.unwrap().is_some());

    // One unselected native write uses the same key. Even a validly
    // authorized subset cannot destroy the key for both.
    let shared = make(
        Selector::Writes(BTreeSet::from([record.provenance.key.id.clone()])),
        "remote-1",
        None,
    );
    let shared_approval = Approval(service.digest(&shared).unwrap());
    assert_eq!(
        service.erase(&shared, &shared_approval).await,
        Err(Error::Scope)
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    assert!(!service.blocks(&key, &[]).await.unwrap());
    assert!(writer.get(&record.provenance.key).await.unwrap().is_some());

    // An approved inventory lists a purported backup version still used by
    // another owner. Reject before committing tombstones or calling providers.
    let other_owner = UserHandle::from_bytes([46; 8]);
    let mut unrelated = Record {
        provenance: record.provenance.clone(),
        text: record.text.clone(),
    };
    unrelated.provenance.writer = Subject::User(other_owner.clone());
    unrelated.provenance.key.partition.owner = Owner::Personal(other_owner);
    assert!(matches!(
        reader.insert(&unrelated).await,
        Ok(Insert::Written)
    ));
    let overlapping = make(
        Selector::PersonalPartition,
        "remote-1",
        Some(Keys::new().id),
    );
    let authorized = Approval(service.digest(&overlapping).unwrap());
    assert_eq!(
        service.erase(&overlapping, &authorized).await,
        Err(Error::Scope)
    );
    assert!(!service.blocks(&key, &[]).await.unwrap());
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    assert_eq!(manager.destructions.load(Ordering::SeqCst), 0);
    assert!(writer.get(&record.provenance.key).await.unwrap().is_some());
    assert!(
        reader
            .get(&unrelated.provenance.key)
            .await
            .unwrap()
            .is_some()
    );

    drop(writer); // Drain the writer and release its cached data key.
    let pending = || Ok(Outcome::Pending(BTreeSet::from([remote.store.clone()])));
    assert_eq!(service.erase(&plan, &approval).await, pending());
    assert!(service.blocks(&key, &[]).await.unwrap());
    assert!(reader.get(&record.provenance.key).await.unwrap().is_none());
    assert_eq!(manager.active.lock().unwrap().len(), 2);
    let mut other = key.clone();
    other.partition.owner = Owner::Personal(UserHandle::from_bytes([8; 8]));
    assert!(!service.blocks(&other, &[]).await.unwrap());
    assert!(
        service
            .blocks(&other, std::slice::from_ref(&key))
            .await
            .unwrap()
    );
    drop(service);

    let service = configured(
        connect_eraser(source, server, db).await,
        remote.domain.clone(),
    );
    let altered = make(Selector::PersonalPartition, "remote-2", None);
    let altered_approval = Approval(service.digest(&altered).unwrap());
    assert_eq!(
        service.erase(&altered, &altered_approval).await,
        Err(Error::Unavailable(Unavailable))
    );
    // Verify that the prior operation survived the failed retry. Await its
    // rollback on this session before the synchronous fixture takes the lock.
    assert!(service.blocks(&key, &[]).await.unwrap());
    holds::place(db, &owner, 4);
    provider.lagging.store(false, Ordering::SeqCst);
    for first_vote in [false, true] {
        if first_vote {
            // Repeated votes and an alias of the same person are still one vote.
            holds::request_lift(db, &owner, 4);
        }
        assert_eq!(
            service.erase(&plan, &approval).await,
            Ok(Outcome::LegalHold)
        );
        assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
        assert!(provider.record.lock().unwrap().is_some());
        assert_eq!(manager.active.lock().unwrap().len(), 2);
        assert!(service.blocks(&key, &[]).await.unwrap());
    }
    holds::complete_lift(db, &owner, 4);

    manager.wrong_receipt.store(true, Ordering::SeqCst);
    assert_eq!(service.erase(&plan, &approval).await, pending());
    assert!(provider.record.lock().unwrap().is_none());
    let receipts = || db.sql(DATABASE, "SELECT count(*) FROM tatarus_memory.retirement");
    assert_eq!(receipts().trim(), "1");
    // Destruction committed but the signed proof did not verify. No live
    // key remains for an ownership lookup. A bad proof still cannot suffice.
    assert!(manager.active.lock().unwrap().is_empty());
    let calls = provider.calls.load(Ordering::SeqCst);
    assert_eq!(service.erase(&plan, &approval).await, pending());
    assert_eq!(provider.calls.load(Ordering::SeqCst), calls);
    assert_eq!(receipts().trim(), "1");

    // Recovery needs both the exact signed statement and direct read-back.
    manager.wrong_receipt.store(false, Ordering::SeqCst);
    provider.readable.store(false, Ordering::SeqCst);
    assert_eq!(service.erase(&plan, &approval).await, pending());
    assert_eq!(receipts().trim(), "1");
    provider.readable.store(true, Ordering::SeqCst);
    let second = configured(
        connect_eraser(source, server, db).await,
        remote.domain.clone(),
    );
    let (left, right) = tokio::join!(
        service.erase(&plan, &approval),
        second.erase(&plan, &approval)
    );
    assert_eq!(left, Ok(Outcome::Complete));
    assert_eq!(right, Ok(Outcome::Complete));
    assert_eq!(receipts().trim(), "2");
    assert_eq!(manager.destructions.load(Ordering::SeqCst), 2);
    assert!(
        reader
            .get(&unrelated.provenance.key)
            .await
            .unwrap()
            .is_some()
    );
    assert!(manager.active.lock().unwrap().is_empty());
    let calls = provider.calls.load(Ordering::SeqCst);
    assert_eq!(service.erase(&plan, &approval).await, Ok(Outcome::Complete));
    assert_eq!(provider.calls.load(Ordering::SeqCst), calls);
    assert!(service.blocks(&key, &[]).await.unwrap());

    // A partially restored database cannot prove completion just because
    // the operation row says it is complete.
    let flip_signature = || {
        db.sql(
            DATABASE,
            "UPDATE tatarus_memory.retirement SET
        signature = set_byte(signature, 0, get_byte(signature, 0) # 1)",
        )
    };
    flip_signature();
    assert_eq!(service.erase(&plan, &approval).await, Err(Error::Denied));
    assert!(service.blocks(&key, &[]).await.unwrap());
    flip_signature();
    db.sql(
        DATABASE,
        &format!(
            "DELETE FROM tatarus_memory.tombstone WHERE tenant = 'finance' AND operation = '{}'",
            plan.data().id().as_str(),
        ),
    );
    assert_eq!(
        service.erase(&plan, &approval).await,
        Err(Error::Unavailable(Unavailable))
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), calls);
}
