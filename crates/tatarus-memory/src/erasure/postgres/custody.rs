//! Provider and key retirement share one operation commitment. The legacy
//! native-only Journal cannot mark this operation complete, or vice versa.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use tatarus_canon::canonical_bytes_of;
use tatarus_core::{BackendName, KeyId, Namespace, Sha256Digest};
use tatarus_crypto::{PublicKey, sha256};
use tokio::time::timeout;
use tokio_postgres::Transaction;

use super::{
    Attempt, DEADLINE, Plan, PostgresErasure, Preparation, Presence, Provider, Selection, Target,
    Unavailable, partition_address, prepare, records_present, status, subject_lock,
};
use crate::erasure::{Error, Outcome};
use crate::{EntryKey, Partition};

/// Additive migration for signed destruction evidence, after the promotion migration.
pub const CUSTODY_SCHEMA: &str = include_str!("../../../sql/erasure-custody.sql");

/// Erasure scope with the complete inventory of dedicated content-key versions,
/// including any still needed to decrypt older backups.
pub struct CustodyPlan {
    data: Plan,
    versions: BTreeMap<Partition, BTreeSet<KeyId>>,
}

impl CustodyPlan {
    /// Binds exactly one nonempty, bounded set of key versions per partition.
    ///
    /// # Errors
    /// Missing, extra or oversized key inventories fail before authorization.
    pub fn new(data: Plan, versions: BTreeMap<Partition, BTreeSet<KeyId>>) -> Result<Self, Error> {
        if data.targets().len() != versions.len()
            || data.targets().iter().any(|target| {
                versions
                    .get(&target.partition)
                    .is_none_or(|ids| ids.is_empty() || ids.len() > 64)
            })
        {
            return Err(Error::Scope);
        }
        Ok(Self { data, versions })
    }

    /// The validated subject, selection and backup retention boundaries.
    #[must_use]
    pub const fn data(&self) -> &Plan {
        &self.data
    }

    /// The sorted versions under review for each selected partition.
    #[must_use]
    pub const fn versions(&self) -> &BTreeMap<Partition, BTreeSet<KeyId>> {
        &self.versions
    }
}

/// A trusted authority over the operator and exact coordinated operation.
pub trait AuthorizeCustody: Sync {
    /// Compare the authenticated operator's approval to the scope and commitment.
    fn permits(&self, plan: &CustodyPlan, digest: Sha256Digest) -> Result<bool, Unavailable>;
}

/// One authorized key retirement. The target is drawn from the approved plan.
pub struct Retirement<'a> {
    attempt: Attempt<'a>,
    versions: &'a BTreeSet<KeyId>,
}

impl Retirement<'_> {
    /// Exact data subject, target and authenticated operation commitment.
    #[must_use]
    pub fn attempt(&self) -> &Attempt<'_> {
        &self.attempt
    }

    /// Every key version to retire within the selected scope.
    #[must_use]
    pub const fn versions(&self) -> &BTreeSet<KeyId> {
        self.versions
    }

    /// Canonical statement for the independent key manager to sign **after**
    /// verifying destruction. The commitment includes the complete version list.
    ///
    /// # Errors
    /// Refuses an unrepresentable partition or statement.
    pub fn statement(&self) -> Result<Vec<u8>, Unavailable> {
        canonical_bytes_of(&(
            "tatarus.memory.keys-destroyed.v1",
            self.attempt.digest(),
            partition_address(&self.attempt.target().partition)?,
        ))
        .map_err(|_| Unavailable)
    }
}

/// Independent key manager. Implementations must reconcile backup versions,
/// serialize destruction with holds at commit, and never reissue retired keys.
/// Do not accept a caller-supplied key identifier as proof of ownership.
pub trait KeyCustody: Sync {
    /// Confirm complete coverage and exclusive use by exactly this selection.
    /// A shared key requires re-encryption of all unrelated records first.
    fn exclusive(
        &self,
        target: &Retirement<'_>,
    ) -> impl Future<Output = Result<bool, Unavailable>> + Send;

    /// Retire all selected versions idempotently, rechecking ownership at commit.
    fn destroy(
        &self,
        target: &Retirement<'_>,
    ) -> impl Future<Output = Result<(), Unavailable>> + Send;

    /// Independently verify irreversible destruction and return the signature
    /// on [Retirement::statement]. Disabled or scheduled keys are insufficient.
    /// Retain this proof for retries after the live ownership record is gone.
    fn proof(
        &self,
        target: &Retirement<'_>,
    ) -> impl Future<Output = Result<Vec<u8>, Unavailable>> + Send;
}

/// Registry key for one approved remote store. The tuple is tenant, processing
/// domain, store. The native store name is reserved for the PostgreSQL adapter.
pub type ProviderRoute = (Namespace, BackendName, BackendName);

fn route(target: &Target) -> ProviderRoute {
    let p = &target.partition;
    (p.tenant.clone(), p.domain.clone(), p.store.clone())
}

/// Configured from the trusted Registry and key manager, independently of
/// incoming requests. Adapters must enforce the tombstones on all reads,
/// including derived writes and restored backups.
pub struct CustodyCoordinator<P, K> {
    native: PostgresErasure,
    managed: BTreeMap<ProviderRoute, P>,
    custody: K,
    attestor: PublicKey,
}

impl PostgresErasure {
    /// Consumes the native session, reserving it for the coordinated path.
    ///
    /// # Errors
    /// Rejects a managed route that would shadow the native store.
    pub fn with_custody<P: Provider, K: KeyCustody>(
        self,
        managed: BTreeMap<ProviderRoute, P>,
        custody: K,
        attestor: PublicKey,
    ) -> Result<CustodyCoordinator<P, K>, Error> {
        if managed
            .keys()
            .any(|(_, _, name)| *name == self.native_store)
        {
            return Err(Error::Scope);
        }
        Ok(CustodyCoordinator {
            native: self,
            managed,
            custody,
            attestor,
        })
    }
}

impl<P: Provider, K: KeyCustody> CustodyCoordinator<P, K> {
    /// Commitment for operator review and for every provider attempt. Both
    /// target and version inventories use the same canonical partition order.
    ///
    /// # Errors
    /// Rejects a missing route or unrepresentable scope.
    pub fn digest(&self, plan: &CustodyPlan) -> Result<Sha256Digest, Error> {
        if plan.data.targets().iter().any(|t| {
            t.partition.store != self.native.native_store && !self.managed.contains_key(&route(t))
        }) {
            return Err(Error::Scope);
        }
        let bytes = canonical_bytes_of(&(
            "tatarus.memory.custody-plan.v1",
            plan.data.digest()?,
            &self.native.native_store,
            self.attestor.key_id(),
            plan.versions.values().collect::<Vec<_>>(),
        ))
        .map_err(|_| Error::Scope)?;
        Ok(sha256(&bytes))
    }

    /// Check a managed record and every independently verified source write
    /// before releasing it. Refuse a provider that cannot supply full lineage.
    /// A tombstone continues to block records after a backup is restored.
    ///
    /// # Errors
    /// Refuses unknown routes, mismatched security domains or unavailable evidence.
    pub async fn blocks(&self, key: &EntryKey, origins: &[EntryKey]) -> Result<bool, Unavailable> {
        let partition = &key.partition;
        let route = (
            partition.tenant.clone(),
            partition.domain.clone(),
            partition.store.clone(),
        );
        if !self.managed.contains_key(&route) || origins.len() > crate::erasure::MAX_WRITES {
            return Err(Unavailable);
        }
        let mut partitions = Vec::new();
        let mut addresses = Vec::new();
        for entry in std::iter::once(key).chain(origins) {
            if entry.partition.tenant != partition.tenant
                || entry.partition.domain != partition.domain
            {
                return Err(Unavailable);
            }
            partitions.push(partition_address(&entry.partition)?.as_bytes().to_vec());
            addresses.push(super::entry_address(entry)?.as_bytes().to_vec());
        }
        timeout(DEADLINE, async {
            let db = self.native.db.lock().await;
            let row = db
                .query_one(
                    "SELECT EXISTS (SELECT FROM tatarus_memory.tombstone t
                 JOIN unnest($1::bytea[], $2::bytea[]) AS k(partition_address, address)
                   ON t.partition_address=k.partition_address
                  AND t.entry_address IN (k.address, '\\x'::bytea))",
                    &[&partitions, &addresses],
                )
                .await
                .map_err(|_| Unavailable)?;
            row.try_get(0).map_err(|_| Unavailable)
        })
        .await
        .map_err(|_| Unavailable)?
    }

    /// Commit the multi-store tombstones, then issue bounded, idempotent
    /// provider and key-manager operations. A retry uses the original approval.
    ///
    /// # Errors
    /// Rejects invalid authority, changed inventories and unavailable journals.
    /// On an ambiguous commit, retain tombstones and retry the identical plan.
    pub async fn erase(
        &self,
        plan: &CustodyPlan,
        authorization: &impl AuthorizeCustody,
    ) -> Result<Outcome, Error> {
        let digest = self.digest(plan)?;
        require_approval(authorization, plan, digest)?;
        let retirements = plan.retirements(digest)?;
        let start = async {
            let mut db = self.native.db.lock().await;
            let tx = db.transaction().await.map_err(|_| Unavailable)?;
            subject_lock(&tx, &plan.data).await?;
            let privileges = tx.query_one(
                "SELECT has_table_privilege(current_user,'tatarus_memory.retirement','SELECT')
                 AND has_table_privilege(current_user,'tatarus_memory.retirement','INSERT')
                 AND NOT has_table_privilege(current_user,'tatarus_memory.retirement','UPDATE,DELETE,TRUNCATE,TRIGGER')
                 AND NOT has_any_column_privilege(current_user,'tatarus_memory.retirement','UPDATE')",
                &[],
            ).await.map_err(|_| Unavailable)?;
            if !privileges.try_get::<_, bool>(0).map_err(|_| Unavailable)? {
                return Err(Error::Denied);
            }
            require_approval(authorization, plan, digest)?;
            let state = prepare(&tx, &plan.data, digest).await?;
            if state != Preparation::LegalHold {
                for item in &retirements {
                    let saved = self.evidence(&tx, item).await?;
                    if !saved && state == Preparation::Complete {
                        return Err(Error::Unavailable(Unavailable));
                    }
                    if state == Preparation::Ready
                        && item.attempt.target.partition.store == self.native.native_store
                    {
                        check_inventory(&tx, item).await?;
                    }
                }
            }
            tx.commit().await.map_err(|_| Unavailable)?;
            Ok(state)
        };
        match timeout(DEADLINE, start).await.map_err(|_| Unavailable)?? {
            Preparation::Complete => return Ok(Outcome::Complete),
            Preparation::LegalHold => return Ok(Outcome::LegalHold),
            Preparation::Ready => {}
        }

        let mut pending = BTreeSet::new();
        for item in &retirements {
            let work = async {
                let mut db = self.native.db.lock().await;
                let tx = db.transaction().await.map_err(|_| Unavailable)?;
                subject_lock(&tx, &plan.data).await?;
                match status(&tx, &plan.data, digest).await?.ok_or(Unavailable)? {
                    Preparation::Ready => {}
                    state @ (Preparation::LegalHold | Preparation::Complete) => {
                        return Ok::<_, Error>(Some(state));
                    }
                }
                require_approval(authorization, plan, digest)?;
                let verified = self.retire(&tx, item, plan, authorization).await?;
                tx.commit().await.map_err(|_| Unavailable)?;
                Ok(verified.then_some(Preparation::Ready))
            };
            match timeout(DEADLINE, work).await {
                Ok(Ok(Some(Preparation::Complete))) => return Ok(Outcome::Complete),
                Ok(Ok(Some(Preparation::LegalHold))) => return Ok(Outcome::LegalHold),
                Ok(Ok(Some(Preparation::Ready))) => {}
                Ok(Err(err)) => return Err(err),
                Err(_) | Ok(Ok(None)) => {
                    pending.insert(item.attempt.target.partition.store.clone());
                }
            }
        }
        if !pending.is_empty() {
            return Ok(Outcome::Pending(pending));
        }
        timeout(
            DEADLINE,
            self.finish(plan, digest, authorization, &retirements),
        )
        .await
        .map_err(|_| Error::Unavailable(Unavailable))?
    }

    // A partially restored journal must neither authorize deletion without
    // its tombstones nor return completion without signed custody evidence.
    async fn evidence(&self, tx: &Transaction<'_>, item: &Retirement<'_>) -> Result<bool, Error> {
        let plan = item.attempt.plan();
        let selection = Selection::new(item.attempt.target())?;
        let row = tx
            .query_one(
                "SELECT t.total, r.statement, r.signature FROM (
                 SELECT count(*) AS total FROM tatarus_memory.tombstone
                 WHERE tenant=$1 AND operation=$2 AND partition_address=$3
                   AND entry_address=ANY($4::bytea[])
             ) AS t LEFT JOIN tatarus_memory.retirement r
                 ON r.tenant=$1 AND r.operation=$2 AND r.partition_address=$3",
                &[
                    &plan.tenant().as_str(),
                    &plan.id().as_str(),
                    &selection.partition.as_slice(),
                    &selection.addresses,
                ],
            )
            .await
            .map_err(|_| Unavailable)?;
        let expected = i64::try_from(selection.addresses.len()).map_err(|_| Error::Scope)?;
        if row.try_get::<_, i64>(0).map_err(|_| Unavailable)? != expected {
            return Err(Error::Unavailable(Unavailable));
        }
        let Some(message) = row
            .try_get::<_, Option<&[u8]>>(1)
            .map_err(|_| Unavailable)?
        else {
            return Ok(false);
        };
        let signature: &[u8] = row.try_get(2).map_err(|_| Unavailable)?;
        if message != item.statement()? || self.attestor.verify_low_s(message, signature).is_err() {
            return Err(Error::Denied);
        }
        Ok(true)
    }

    async fn verified_proof(&self, item: &Retirement<'_>, statement: &[u8]) -> Option<Vec<u8>> {
        let signature = self.custody.proof(item).await.ok()?;
        (signature.len() == 64 && self.attestor.verify_low_s(statement, &signature).is_ok())
            .then_some(signature)
    }

    async fn retire(
        &self,
        tx: &Transaction<'_>,
        item: &Retirement<'_>,
        plan: &CustodyPlan,
        authorization: &impl AuthorizeCustody,
    ) -> Result<bool, Error> {
        let attempt = &item.attempt;
        let data = attempt.plan();
        let target = attempt.target();
        let statement = item.statement()?;
        let partition = partition_address(&target.partition)?;
        let saved = self.evidence(tx, item).await?;
        // A lost response or local rollback can leave no live key to inspect.
        // Require the exact signed retirement before reconciling such a target.
        let recovered = if !saved && self.custody.exclusive(item).await != Ok(true) {
            let Some(signature) = self.verified_proof(item, &statement).await else {
                return Ok(false);
            };
            Some(signature)
        } else {
            None
        };

        require_approval(authorization, plan, attempt.digest())?;
        if target.partition.store == self.native.native_store {
            tx.query_one(
                "SELECT tatarus_memory.lock_partition($1)",
                &[&partition.as_bytes().as_slice()],
            )
            .await
            .map_err(|_| Unavailable)?;
            check_inventory(tx, item).await?;
            require_approval(authorization, plan, attempt.digest())?;
            super::delete_records(tx, &Selection::new(target)?).await?;
        } else {
            let provider = self.managed.get(&route(target)).ok_or(Error::Scope)?;
            // Only direct read-back resolves a lost acknowledgement.
            let _reply = provider.delete(attempt).await;
        }
        if !self.absent(tx, attempt).await? {
            return Ok(false);
        }
        if saved {
            return Ok(true);
        }

        let signature = if let Some(signature) = recovered {
            signature
        } else {
            require_approval(authorization, plan, attempt.digest())?;
            let _reply = self.custody.destroy(item).await;
            let Some(signature) = self.verified_proof(item, &statement).await else {
                return Ok(false);
            };
            signature
        };
        tx.execute(
            "INSERT INTO tatarus_memory.retirement
            (tenant, operation, partition_address, statement, signature) VALUES ($1,$2,$3,$4,$5)",
            &[
                &data.tenant().as_str(),
                &data.id().as_str(),
                &partition.as_bytes().as_slice(),
                &statement,
                &signature,
            ],
        )
        .await
        .map_err(|_| Unavailable)?;
        Ok(true)
    }

    async fn absent(&self, tx: &Transaction<'_>, attempt: &Attempt<'_>) -> Result<bool, Error> {
        if attempt.target().partition.store == self.native.native_store {
            Ok(!records_present(tx, &Selection::new(attempt.target())?).await?)
        } else {
            let provider = self
                .managed
                .get(&route(attempt.target()))
                .ok_or(Error::Scope)?;
            Ok(provider.read_back(attempt).await == Ok(Presence::Absent))
        }
    }

    async fn finish(
        &self,
        plan: &CustodyPlan,
        digest: Sha256Digest,
        authorization: &impl AuthorizeCustody,
        retirements: &[Retirement<'_>],
    ) -> Result<Outcome, Error> {
        let mut db = self.native.db.lock().await;
        let tx = db.transaction().await.map_err(|_| Unavailable)?;
        let data = &plan.data;
        subject_lock(&tx, data).await?;
        match status(&tx, data, digest).await?.ok_or(Unavailable)? {
            Preparation::Complete => return Ok(Outcome::Complete),
            Preparation::LegalHold => return Ok(Outcome::LegalHold),
            Preparation::Ready => {}
        }
        let mut pending = BTreeSet::new();
        for item in retirements {
            if !self.evidence(&tx, item).await? {
                return Err(Error::Unavailable(Unavailable));
            }
            if !self.absent(&tx, &item.attempt).await? {
                pending.insert(item.attempt.target().partition.store.clone());
            }
        }
        if !pending.is_empty() {
            return Ok(Outcome::Pending(pending));
        }
        require_approval(authorization, plan, digest)?;
        let count = i64::try_from(data.targets().len()).map_err(|_| Error::Scope)?;
        let updated = tx
            .execute(
                "UPDATE tatarus_memory.erasure SET completed=true
             WHERE tenant=$1 AND operation=$2 AND digest=$3
             AND (SELECT count(*) FROM tatarus_memory.retirement
                  WHERE tenant=$1 AND operation=$2)=$4",
                &[
                    &data.tenant().as_str(),
                    &data.id().as_str(),
                    &digest.as_bytes().as_slice(),
                    &count,
                ],
            )
            .await
            .map_err(|_| Unavailable)?;
        if updated != 1 {
            return Err(Error::Unavailable(Unavailable));
        }
        tx.commit().await.map_err(|_| Unavailable)?;
        Ok(Outcome::Complete)
    }
}

impl CustodyPlan {
    fn retirements(&self, digest: Sha256Digest) -> Result<Vec<Retirement<'_>>, Error> {
        self.data
            .targets()
            .iter()
            .map(|target| {
                Ok(Retirement {
                    attempt: Attempt {
                        plan: &self.data,
                        target,
                        digest,
                    },
                    versions: self.versions.get(&target.partition).ok_or(Error::Scope)?,
                })
            })
            .collect()
    }
}

fn require_approval(
    authorization: &impl AuthorizeCustody,
    plan: &CustodyPlan,
    digest: Sha256Digest,
) -> Result<(), Error> {
    if !authorization.permits(plan, digest)? {
        return Err(Error::Denied);
    }
    Ok(())
}

// Every selected row (even one already wiped) needs a key retirement.
// Check version use across all native partitions, including wiped rows which
// can survive in backups. The key manager must still fence concurrent writes.
// Every promoted or derived destination also needs an explicit tombstone
// in this operation. Its own target then checks that partition's key versions.
async fn check_inventory(tx: &Transaction<'_>, item: &Retirement<'_>) -> Result<(), Error> {
    let selection = Selection::new(item.attempt.target())?;
    let versions: Vec<_> = item.versions.iter().map(KeyId::as_str).collect();
    let plan = item.attempt.plan();
    let row = tx.query_one(
        "SELECT EXISTS (SELECT FROM tatarus_memory.entry e
         WHERE (e.partition_address=$1 AND
                (($2 OR e.address=ANY($3::bytea[])) <> (e.key_id=ANY($4::text[]))))
            OR ((e.key_id=ANY($4::text[])
                 OR (e.promoted_from_partition=$1 AND ($2 OR e.promoted_from_entry=ANY($3::bytea[])))
                 OR EXISTS (SELECT FROM tatarus_memory.derived d
                     WHERE d.address=e.address AND d.partition_address=e.partition_address
                       AND d.origin_partition=$1 AND ($2 OR d.origin_address=ANY($3::bytea[]))))
                AND NOT EXISTS (SELECT FROM tatarus_memory.tombstone t
                     WHERE t.tenant=$5 AND t.operation=$6 AND t.partition_address=e.partition_address
                       AND t.entry_address IN (e.address, '\\x'::bytea))))",
        &[&selection.partition.as_slice(), &selection.all, &selection.addresses, &versions,
          &plan.tenant().as_str(), &plan.id().as_str()],
    ).await.map_err(|_| Unavailable)?;
    if row.try_get::<_, bool>(0).map_err(|_| Unavailable)? {
        return Err(Error::Scope);
    }
    Ok(())
}
