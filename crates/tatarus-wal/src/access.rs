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
//!
//! # A person's decision
//!
//! One statement is granted apart from its kind. An outcome that says what a
//! person decided became of a call
//! ([`DispatchOutcome::is_persons_decision`]) may be written only by a
//! resolver: a workload that is granted to record such decisions. The grant
//! of outcomes to an enforcement point does not cover it, and a resolver's
//! grant covers nothing else. Without the separation an enforcement point
//! could close any operation, its own or another's, by saying that a person
//! had decided.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::SpiffeId;

#[cfg(doc)]
use crate::statement::DispatchOutcome;
use crate::statement::{Statement, StatementKind};

/// Who may use the WAL, and for what. Deny by default.
///
/// A writer is granted the kinds of statement it may write: the Engine's
/// node writes intents and outcomes, the Token Service's writes mint records
/// and approval uses, and the Revocation service's writes its acceptances. A
/// node whose key is stolen then cannot forge the records of another
/// service: a replica refuses them, and a reader that is handed them by a
/// replica that did not refuse reports them and does not join them.
///
/// A resolver is granted one thing: to record what a person decided became
/// of a call whose outcome was unknown (see the [module](self)
/// documentation).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalAccess {
    writers: BTreeMap<SpiffeId, BTreeSet<StatementKind>>,
    resolvers: BTreeSet<SpiffeId>,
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

    /// Lets `workload` record a person's decision on an outcome that was
    /// unknown. It is the only statement the grant covers.
    #[must_use]
    pub fn allow_resolver(mut self, workload: SpiffeId) -> Self {
        self.resolvers.insert(workload);
        self
    }

    /// Lets `workload` read records.
    #[must_use]
    pub fn allow_reader(mut self, workload: SpiffeId) -> Self {
        self.readers.insert(workload);
        self
    }

    /// Whether `workload` may write `statement`.
    ///
    /// A person's decision takes the resolver's grant and no other. Every
    /// other statement takes the grant of its kind.
    #[must_use]
    pub fn may_write(&self, workload: &SpiffeId, statement: &Statement) -> bool {
        match statement {
            Statement::Outcome(outcome) if outcome.is_persons_decision() => {
                self.resolvers.contains(workload)
            }
            Statement::Intent(_)
            | Statement::Outcome(_)
            | Statement::Mint(_)
            | Statement::ApprovalUse(_)
            | Statement::RevocationAccepted(_) => self.is_granted(workload, statement.kind()),
        }
    }

    /// Whether `workload` may write some statement of `kind`.
    ///
    /// A replica asks this before it reads a payload or checks a signature,
    /// so that a caller with no business writing the kind costs it nothing.
    /// It is not the decision: a `true` here is followed by
    /// [`may_write`](Self::may_write) on the statement.
    #[must_use]
    pub fn may_write_kind(&self, workload: &SpiffeId, kind: StatementKind) -> bool {
        self.is_granted(workload, kind)
            || (kind == StatementKind::DispatchOutcome && self.resolvers.contains(workload))
    }

    fn is_granted(&self, workload: &SpiffeId, kind: StatementKind) -> bool {
        self.writers
            .get(workload)
            .is_some_and(|kinds| kinds.contains(&kind))
    }

    /// Whether `workload` may read records.
    #[must_use]
    pub fn may_read(&self, workload: &SpiffeId) -> bool {
        self.readers.contains(workload)
    }

    /// Whether `workload` may write at least one statement.
    #[must_use]
    pub fn is_writer(&self, workload: &SpiffeId) -> bool {
        self.resolvers.contains(workload)
            || self
                .writers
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
