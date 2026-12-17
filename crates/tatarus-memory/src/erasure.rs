//! Coordinates erasure from a durable tombstone to direct provider verification.
//!
//! The operator authorizes the complete plan. The journal binds its operation
//! ID to its exact scope, records tombstones, and checks legal holds when
//! issuing a provider attempt. Providers must deduplicate by operation and
//! target, and serialize any new legal hold against the deletion commit.

use std::collections::BTreeSet;
use std::future::Future;

use serde::Serialize;
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{BackendName, Namespace, OperationId, Sha256Digest, UnixMillis, UserHandle};
use tatarus_crypto::sha256;

use crate::{EntryKey, ErasureCheck, Owner, Partition, Unavailable};

mod postgres;
pub use postgres::PostgresErasure;
pub use postgres::custody::{
    AuthorizeCustody, CUSTODY_SCHEMA, CustodyCoordinator, CustodyPlan, KeyCustody, ProviderRoute,
    Retirement,
};

const MAX_PARTITIONS: usize = 64;
const MAX_WRITES: usize = 1_024;

/// Personal partitions may be erased in full. A shared partition needs a
/// list of verified writes attributable to the named data subject.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub enum Selector {
    /// All data for the owner in a personal partition.
    PersonalPartition,
    /// Exact writes and their derived records in this partition.
    Writes(BTreeSet<OperationId>),
}

/// Scope and backup retention for a single store partition.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Target {
    /// Registry-resolved partition of an approved provider.
    pub partition: Partition,
    /// Specific writes or the owning subject's personal partition.
    pub selector: Selector,
    /// End of the provider's retention for backups that can restore these bytes.
    pub backups_expire_at: UnixMillis,
}

/// A bounded, deterministic deletion plan. The trusted subject index must
/// enumerate every target before the operator authorizes the plan.
#[derive(Serialize)]
pub struct Plan {
    id: OperationId,
    tenant: Namespace,
    subject: UserHandle,
    targets: Vec<Target>,
    retain_until: UnixMillis,
}

impl Plan {
    /// Validates and sorts the targets. Tombstones remain through the latest
    /// applicable provider backup deadline.
    ///
    /// # Errors
    /// Refuses cross-tenant, cross-owner, duplicate, empty or oversized scope.
    pub fn new(
        id: OperationId,
        tenant: Namespace,
        subject: UserHandle,
        mut targets: Vec<Target>,
    ) -> Result<Self, Error> {
        if targets.is_empty() || targets.len() > MAX_PARTITIONS {
            return Err(Error::Scope);
        }
        targets.sort_by(|left, right| left.partition.cmp(&right.partition));
        let mut partitions = BTreeSet::new();
        let mut writes = 0usize;
        for target in &targets {
            if target.partition.tenant != tenant || !partitions.insert(&target.partition) {
                return Err(Error::Scope);
            }
            if matches!(&target.partition.owner, Owner::Personal(owner) if owner != &subject) {
                return Err(Error::Scope);
            }
            match &target.selector {
                Selector::PersonalPartition if matches!(&target.partition.owner, Owner::Personal(owner) if owner == &subject) =>
                    {}
                Selector::Writes(ids) if !ids.is_empty() => {
                    writes = writes.saturating_add(ids.len())
                }
                Selector::PersonalPartition | Selector::Writes(_) => return Err(Error::Scope),
            }
        }
        if writes > MAX_WRITES {
            return Err(Error::Scope);
        }
        let retain_until = targets
            .iter()
            .map(|target| target.backups_expire_at)
            .max()
            .ok_or(Error::Scope)?;
        Ok(Self {
            id,
            tenant,
            subject,
            targets,
            retain_until,
        })
    }

    /// Stable erasure operation ID, used as the provider idempotency key.
    #[must_use]
    pub const fn id(&self) -> &OperationId {
        &self.id
    }

    /// Exact authenticated tenant owning the operation.
    #[must_use]
    pub const fn tenant(&self) -> &Namespace {
        &self.tenant
    }

    /// Opaque subject identifier recorded in the tombstone.
    #[must_use]
    pub const fn subject(&self) -> &UserHandle {
        &self.subject
    }

    /// Provider partitions covered by the plan.
    #[must_use]
    pub fn targets(&self) -> &[Target] {
        &self.targets
    }

    /// Keep the tombstone through this inclusive boundary.
    #[must_use]
    pub const fn retain_until(&self) -> UnixMillis {
        self.retain_until
    }

    /// Fingerprint for binding retries and legal-hold checks to this exact plan.
    ///
    /// # Errors
    /// Refuses an unrepresentable commitment, such as an out-of-range timestamp.
    pub fn digest(&self) -> Result<Sha256Digest, Error> {
        let bytes = canonical_bytes_of(self).map_err(|_| Error::Scope)?;
        Ok(sha256(&bytes))
    }

    /// Whether a record or any of its independently established source writes
    /// is covered by this tombstone. This is the journal-side predicate the
    /// guard's read path evaluates through [`ErasureCheck`]: for a single
    /// authorised plan the plan itself is the check; for the durable
    /// journal the same semantics are answered from committed tombstones.
    #[must_use]
    pub fn blocks(&self, entry: &EntryKey, derived_from: &[EntryKey]) -> bool {
        self.blocks_key(entry) || derived_from.iter().any(|origin| self.blocks_key(origin))
    }

    fn blocks_key(&self, key: &EntryKey) -> bool {
        self.targets.iter().any(|target| {
            target.partition == key.partition
                && match &target.selector {
                    Selector::PersonalPartition => true,
                    Selector::Writes(ids) => ids.contains(&key.id),
                }
        })
    }
}

/// Journal disposition after serializing concurrent changes to this erasure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preparation {
    /// Durable tombstones exist and the requested operation may proceed.
    Ready,
    /// The data subject is covered by a legal hold.
    LegalHold,
    /// The identical operation previously reached verified completion.
    Complete,
}

/// Authorization over the exact target list, acting operator and data subject.
pub trait Authorize: Sync {
    /// Whether an authenticated operator may erase this plan.
    fn permits(&self, plan: &Plan) -> Result<bool, Unavailable>;
}

/// Durable authority for erasure state and legally effective holds.
pub trait Journal: Sync {
    /// Binds `plan.id()` to its digest and commits tombstones before returning
    /// `Ready`. A conflicting operation ID or unavailable store fails closed.
    fn prepare(
        &self,
        plan: &Plan,
        digest: Sha256Digest,
    ) -> impl Future<Output = Result<Preparation, Unavailable>> + Send;

    /// Checks legal hold and plan binding immediately before each provider attempt.
    /// The provider uses the same operation binding to fence the commit.
    fn may_attempt(
        &self,
        plan: &Plan,
        target: &Target,
        digest: Sha256Digest,
    ) -> impl Future<Output = Result<Preparation, Unavailable>> + Send;

    /// Whether `entry` or any entry in its recorded lineage is covered by
    /// an active tombstone in this journal. The default refuses: a journal
    /// that cannot answer must never be read as "not erased", so the guard
    /// fails closed until the implementation answers from durable state.
    fn blocks(
        &self,
        _entry: &EntryKey,
        _derived_from: &[EntryKey],
    ) -> impl Future<Output = Result<bool, Unavailable>> + Send {
        async { Err(Unavailable) }
    }

    /// Finalizes an unchanged plan without lifting its tombstones.
    fn complete(
        &self,
        plan: &Plan,
        digest: Sha256Digest,
    ) -> impl Future<Output = Result<(), Unavailable>> + Send;
}

/// Presence checked independently of the deletion request's response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// A direct authoritative read found none of the subject's affected data.
    Absent,
    /// A direct read returned an affected record.
    Present,
}

/// Provider operations. The adapter uses the approved Registry configuration,
/// and `plan.id()` with the target identifies retries of the same deletion.
pub trait Provider: Sync {
    /// Deletes the exact subject's data selected by this attempt, only while
    /// the journal's authorization remains valid at the provider commit.
    fn delete(&self, attempt: &Attempt<'_>)
    -> impl Future<Output = Result<(), Unavailable>> + Send;

    /// Reads the provider directly, bypassing the gateway tombstone filter.
    fn read_back(
        &self,
        attempt: &Attempt<'_>,
    ) -> impl Future<Output = Result<Presence, Unavailable>> + Send;
}

/// A target and plan with a fresh journal authorization for a provider attempt.
pub struct Attempt<'a> {
    plan: &'a Plan,
    target: &'a Target,
    digest: Sha256Digest,
}

impl Attempt<'_> {
    /// Operation, tenant and subject for the deletion.
    #[must_use]
    pub const fn plan(&self) -> &Plan {
        self.plan
    }

    /// Exact provider target and deletion scope.
    #[must_use]
    pub const fn target(&self) -> &Target {
        self.target
    }

    /// Binding used for verification and idempotent retries at the provider.
    #[must_use]
    pub const fn digest(&self) -> Sha256Digest {
        self.digest
    }
}

/// Observable operation status after processing all currently authorized targets.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Every provider was verified empty and the journal committed completion.
    Complete,
    /// The operation paused under a legal hold. Existing tombstones stay in effect.
    LegalHold,
    /// Stores whose direct verification still needs to succeed.
    Pending(BTreeSet<BackendName>),
}

/// Erasure refusals safe to report to the authenticated operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Invalid requested scope or unavailable commitment representation.
    #[error("invalid memory erasure scope")]
    Scope,
    /// The authenticated operator lacks authorization over the plan.
    #[error("memory erasure denied")]
    Denied,
    /// A required protection or journal is unavailable.
    #[error(transparent)]
    Unavailable(#[from] Unavailable),
}

/// Prepares and resumes an authorized erasure. After a provider timeout, only
/// the independent read-back can resolve whether its deletion took effect.
///
/// # Errors
/// Refuses an unauthorized plan or one whose journal cannot commit its protections.
pub async fn erase(
    plan: &Plan,
    authorization: &impl Authorize,
    journal: &impl Journal,
    providers: &impl Provider,
) -> Result<Outcome, Error> {
    if !authorization.permits(plan)? {
        return Err(Error::Denied);
    }
    let digest = plan.digest()?;
    match journal.prepare(plan, digest).await? {
        Preparation::LegalHold => return Ok(Outcome::LegalHold),
        Preparation::Complete => return Ok(Outcome::Complete),
        Preparation::Ready => {}
    }
    let mut pending = BTreeSet::new();
    for target in plan.targets() {
        match journal.may_attempt(plan, target, digest).await? {
            Preparation::LegalHold => return Ok(Outcome::LegalHold),
            Preparation::Complete => return Ok(Outcome::Complete),
            Preparation::Ready => {}
        }
        let attempt = Attempt {
            plan,
            target,
            digest,
        };
        let _reply = providers.delete(&attempt).await;
        if providers.read_back(&attempt).await != Ok(Presence::Absent) {
            pending.insert(target.partition.store.clone());
        }
    }
    if !pending.is_empty() {
        return Ok(Outcome::Pending(pending));
    }
    journal.complete(plan, digest).await?;
    Ok(Outcome::Complete)
}

/// A single authorised plan is its own read-path check: the guard evaluates
/// exactly this predicate before releasing a record or accepting a derived
/// write. Deployments with many plans use the durable journal instead,
/// which answers the same question from committed tombstones.
impl ErasureCheck for Plan {
    async fn blocks(
        &self,
        entry: &EntryKey,
        derived_from: &[EntryKey],
    ) -> Result<bool, Unavailable> {
        Ok(Plan::blocks(self, entry, derived_from))
    }
}
