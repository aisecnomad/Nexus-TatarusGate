//! Who may write which kind of statement, and who may read.
//!
//! One policy answers two questions. A replica asks it before it stores a
//! record: may this caller write this kind? A reader of stored records asks
//! it again before a record takes part in reconciliation: was the key that
//! signed this record certified for a workload that may write this kind?
//! (See [`crate::reconcile::VerifiedRecords::from_verified`].)
//!
//! The second question is what makes the grant a property of the evidence
//! and not only of the replica that admitted it. Reconciliation exists to
//! find a component that misbehaved, and a replica is a component.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::SpiffeId;

use crate::statement::StatementKind;

/// Who may use the WAL, and for what. Deny by default.
///
/// A writer is granted the kinds of statement it may write: the Engine's
/// node writes intents and outcomes, the Token Service's writes mint records
/// and approval uses, and the Revocation service's writes its acceptances. A
/// node whose key is stolen then cannot forge the records of another
/// service: a replica refuses them, and a reader that is handed them by a
/// replica that did not refuse reports them and does not join them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalAccess {
    writers: BTreeMap<SpiffeId, BTreeSet<StatementKind>>,
    readers: BTreeSet<SpiffeId>,
}

impl WalAccess {
    /// Nobody may do anything.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Lets `workload` write statements of `kinds`. Calling it again for
    /// the same workload adds kinds.
    #[must_use]
    pub fn allow_writer(
        mut self,
        workload: SpiffeId,
        kinds: impl IntoIterator<Item = StatementKind>,
    ) -> Self {
        self.writers.entry(workload).or_default().extend(kinds);
        self
    }

    /// Lets `workload` read records.
    #[must_use]
    pub fn allow_reader(mut self, workload: SpiffeId) -> Self {
        self.readers.insert(workload);
        self
    }

    /// Whether `workload` may write a statement of `kind`.
    #[must_use]
    pub fn may_write(&self, workload: &SpiffeId, kind: StatementKind) -> bool {
        self.writers
            .get(workload)
            .is_some_and(|kinds| kinds.contains(&kind))
    }

    /// Whether `workload` may read records.
    #[must_use]
    pub fn may_read(&self, workload: &SpiffeId) -> bool {
        self.readers.contains(workload)
    }

    /// Whether `workload` may write at least one kind of statement.
    #[must_use]
    pub fn is_writer(&self, workload: &SpiffeId) -> bool {
        self.writers
            .get(workload)
            .is_some_and(|kinds| !kinds.is_empty())
    }

    /// Whether `workload` may ask for the health report: any workload that
    /// may write or read.
    #[must_use]
    pub fn may_see_health(&self, workload: &SpiffeId) -> bool {
        self.may_read(workload) || self.is_writer(workload)
    }
}
