//! The register of holds and the queries the retention sweep and the memory
//! guard put to it.

use std::collections::{BTreeMap, BTreeSet};

use std::time::Duration;
use tatarus_core::{Namespace, Subject, Txn, UnixMillis};

use crate::authority::HoldAuthority;
use crate::error::{HoldAction, LegalHoldError};
use crate::hold::{Actor, Endorsement, Hold, HoldId, HoldSpec, HoldTarget, Lift};
use crate::receipt::HoldReceipt;

const REVIEW_WINDOW: Duration = Duration::from_secs(300);
const DENY_LIFT: LegalHoldError = LegalHoldError::NotAuthorised {
    action: HoldAction::Lift,
};

/// How many holds a register built with [`LegalHoldRegister::new`] keeps,
/// lifted ones included.
pub const DEFAULT_CAPACITY: usize = 65_536;

/// Every hold ever placed, with an index of the active ones by subject and
/// by tree.
///
/// The register is plain data plus the authorisation port it was built with.
/// It reads no clock: every operation is given `now`, so a test drives it
/// with a [`ManualClock`](tatarus_core::ManualClock) and a service with the
/// system clock. Each query is one ordered-map lookup, so a retention sweep
/// over `n` records against `m` active holds costs `O(n log m)`.
///
/// Durability is the embedding service's: it appends each [`HoldReceipt`] to
/// its ledger and persists the register however it persists other state. The
/// receipts are the record of authority; the register is the index that makes
/// consulting them cheap.
#[derive(Debug)]
pub struct LegalHoldRegister {
    tenant: Namespace,
    pending: BTreeMap<HoldId, Endorsement>,
    authority: Box<dyn HoldAuthority>,
    capacity: usize,
    next_id: u64,
    holds: BTreeMap<HoldId, Hold>,
    by_subject: BTreeMap<Subject, BTreeSet<HoldId>>,
    by_tree: BTreeMap<Txn, BTreeSet<HoldId>>,
}

impl LegalHoldRegister {
    /// An empty register of [`DEFAULT_CAPACITY`] that consults `authority`.
    #[must_use]
    pub fn new(tenant: Namespace, authority: Box<dyn HoldAuthority>) -> Self {
        Self::with_capacity(tenant, authority, DEFAULT_CAPACITY)
    }

    /// An empty register that refuses to hold more than `capacity` holds.
    #[must_use]
    pub fn with_capacity(
        tenant: Namespace,
        authority: Box<dyn HoldAuthority>,
        capacity: usize,
    ) -> Self {
        Self {
            tenant,
            pending: BTreeMap::new(),
            authority,
            capacity,
            next_id: 1,
            holds: BTreeMap::new(),
            by_subject: BTreeMap::new(),
            by_tree: BTreeMap::new(),
        }
    }

    /// Places a hold and returns its identifier and the receipt of placing it.
    ///
    /// The receipt is built before the register changes, so an error leaves
    /// the register as it was. A successful call mutates this instance
    /// immediately. Use a private candidate until external commit succeeds.
    ///
    /// # Errors
    /// [`LegalHoldError::NotAuthorised`] when the port refuses the actor, and
    /// [`LegalHoldError::Full`] when the register is at capacity. The
    /// time must be positive and exactly representable in RFC 3339.
    pub fn place(
        &mut self,
        spec: HoldSpec,
        actor: &Actor,
        now: UnixMillis,
    ) -> Result<(HoldId, HoldReceipt), LegalHoldError> {
        let Actor::Person(person) = actor else {
            return Err(LegalHoldError::NotAuthorised {
                action: HoldAction::Place,
            });
        };
        if !self.authority.may_place(&self.tenant, person, &spec, now) {
            return Err(LegalHoldError::NotAuthorised {
                action: HoldAction::Place,
            });
        }
        if self.holds.len() >= self.capacity {
            return Err(LegalHoldError::Full {
                capacity: self.capacity,
            });
        }
        let hold_id = HoldId::from_u64(self.next_id);
        let (names, reason) = spec.into_parts();
        let receipt = HoldReceipt::new(&self.tenant, hold_id, &names, actor, now, &reason, None)?;

        for target in &names {
            match target {
                HoldTarget::Subject(subject) => {
                    self.by_subject
                        .entry(subject.clone())
                        .or_default()
                        .insert(hold_id);
                }
                HoldTarget::Tree(txn) => {
                    self.by_tree.entry(txn.clone()).or_default().insert(hold_id);
                }
            }
        }
        self.holds.insert(
            hold_id,
            Hold::new(hold_id, names, actor.clone(), now, reason),
        );
        self.next_id = self.next_id.saturating_add(1);
        Ok((hold_id, receipt))
    }

    fn check_review(
        &self,
        id: HoldId,
        actor: &Actor,
        now: UnixMillis,
    ) -> Result<(), LegalHoldError> {
        let hold = self.holds.get(&id).ok_or(LegalHoldError::Unknown(id))?;
        if !hold.is_active() {
            return Err(LegalHoldError::AlreadyLifted(id));
        }
        let Actor::Person(person) = actor else {
            return Err(DENY_LIFT);
        };
        if !self.authority.may_lift(&self.tenant, person, hold, now) {
            return Err(DENY_LIFT);
        }
        crate::receipt::validate_time(now)?;
        if now < hold.placed_at() {
            return Err(LegalHoldError::InvalidTime);
        }
        Ok(())
    }

    /// Install the current tenant directory and discard votes from the
    /// previous roster. Keep active holds and both lookup indexes intact.
    /// Serialize roster changes with this call, including for a live directory.
    pub fn replace_authority(&mut self, authority: Box<dyn HoldAuthority>) {
        self.pending.clear();
        self.authority = authority;
    }

    /// Record a first vote from an authenticated reviewer. This does not
    /// change retention. Repeating a live vote cannot extend its lifetime.
    /// Once it expires, require a fresh decision before calling again.
    /// Discard pending votes on restart or replacement of the roster.
    ///
    /// # Errors
    /// Rejects missing, inactive or unauthorized cases. A different reviewer
    /// cannot overwrite a live vote and must use [Self::lift] to confirm it.
    pub fn endorse_lift(
        &mut self,
        id: HoldId,
        actor: &Actor,
        now: UnixMillis,
    ) -> Result<(), LegalHoldError> {
        self.check_review(id, actor, now)?;
        if let Some(first) = self.pending.get(&id) {
            if now < first.at {
                return Err(DENY_LIFT);
            }
            if now.since(first.at) < REVIEW_WINDOW {
                return if &first.by == actor {
                    Ok(())
                } else {
                    Err(DENY_LIFT)
                };
            }
        }
        self.pending.insert(
            id,
            Endorsement {
                by: actor.clone(),
                at: now,
            },
        );
        Ok(())
    }

    /// A second, distinct tenant reviewer confirms the outstanding vote.
    /// Recheck both people before removing any subject or tree index.
    ///
    /// Lifting deletes nothing. The records the hold protected become
    /// eligible again, and the next retention sweep deletes those past their
    /// period; the memory guard's erasure of a subject the hold named may
    /// proceed. The hold stays in the register with its lifting recorded.
    ///
    /// # Errors
    /// [`LegalHoldError::Unknown`] when no such hold exists,
    /// [`LegalHoldError::AlreadyLifted`] when it was lifted before,
    /// [`LegalHoldError::InvalidTime`] for a time before placement or
    /// outside the supported receipt range, and
    /// [`LegalHoldError::NotAuthorised`] when the port refuses the actor.
    pub fn lift(
        &mut self,
        hold_id: HoldId,
        actor: &Actor,
        now: UnixMillis,
    ) -> Result<HoldReceipt, LegalHoldError> {
        self.check_review(hold_id, actor, now)?;
        let hold = self
            .holds
            .get(&hold_id)
            .ok_or(LegalHoldError::Unknown(hold_id))?;
        let first = self.pending.get(&hold_id).ok_or(DENY_LIFT)?;
        // Count people as in the trust and approval quorums. Directory
        // membership remains an exact lookup on each authenticated identity.
        let (Actor::Person(a), Actor::Person(b)) = (&first.by, actor) else {
            return Err(DENY_LIFT);
        };
        if a.as_str().eq_ignore_ascii_case(b.as_str())
            || now < first.at
            || now.since(first.at) >= REVIEW_WINDOW
        {
            return Err(DENY_LIFT);
        }
        self.check_review(hold_id, &first.by, now)?;
        let receipt = HoldReceipt::new(
            &self.tenant,
            hold_id,
            hold.names(),
            actor,
            now,
            hold.reason(),
            Some(first),
        )?;

        let endorsement = self.pending.remove(&hold_id).ok_or(DENY_LIFT)?;
        for target in hold.names() {
            match target {
                HoldTarget::Subject(subject) => {
                    Self::unindex(&mut self.by_subject, subject, hold_id);
                }
                HoldTarget::Tree(txn) => {
                    Self::unindex(&mut self.by_tree, txn, hold_id);
                }
            }
        }
        if let Some(hold) = self.holds.get_mut(&hold_id) {
            hold.set_lifted(Lift {
                endorsement,
                by: actor.clone(),
                at: now,
            });
        }
        Ok(receipt)
    }

    fn unindex<K: Ord>(index: &mut BTreeMap<K, BTreeSet<HoldId>>, key: &K, hold_id: HoldId) {
        if let Some(ids) = index.get_mut(key) {
            ids.remove(&hold_id);
            if ids.is_empty() {
                index.remove(key);
            }
        }
    }

    /// Removes lifted holds whose lifting happened before `lifted_before`,
    /// freeing capacity, and returns how many were removed. Active holds are
    /// never removed. The receipts remain the record; call this only once
    /// they are durable.
    pub fn prune_lifted(&mut self, lifted_before: UnixMillis) -> usize {
        let before = self.holds.len();
        self.holds
            .retain(|_, hold| hold.lifted().is_none_or(|lift| lift.at >= lifted_before));
        before.saturating_sub(self.holds.len())
    }

    /// The hold with this identifier, lifted or not.
    #[must_use]
    pub fn get(&self, hold_id: HoldId) -> Option<&Hold> {
        self.holds.get(&hold_id)
    }

    /// Every hold in the register, in order of placement.
    pub fn holds(&self) -> impl Iterator<Item = &Hold> {
        self.holds.values()
    }

    /// Every active hold, in order of placement.
    pub fn active_holds(&self) -> impl Iterator<Item = &Hold> {
        self.holds.values().filter(|hold| hold.is_active())
    }

    /// How many holds the register keeps, lifted ones included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.holds.len()
    }

    /// Whether the register keeps no holds at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.holds.is_empty()
    }

    /// The most holds the register keeps.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// The lowest-numbered active hold that names `target`, if any.
    #[must_use]
    pub fn active_hold_on(&self, target: &HoldTarget) -> Option<HoldId> {
        match target {
            HoldTarget::Subject(subject) => self.holding_subject(subject),
            HoldTarget::Tree(txn) => self.holding_tree(txn),
        }
    }

    /// The lowest-numbered active hold that names `subject`, if any.
    #[must_use]
    pub fn holding_subject(&self, subject: &Subject) -> Option<HoldId> {
        self.by_subject
            .get(subject)
            .and_then(|ids| ids.first().copied())
    }

    /// The lowest-numbered active hold that names `txn`, if any.
    #[must_use]
    pub fn holding_tree(&self, txn: &Txn) -> Option<HoldId> {
        self.by_tree.get(txn).and_then(|ids| ids.first().copied())
    }

    /// Whether an active hold names `subject`.
    ///
    /// This is the query for the memory guard's erasure path: while it
    /// answers `true`, an erasure of the subject is suspended
    /// (`Tombstone::hold`), and once it answers `false` again the erasure may
    /// run (`Tombstone::release_hold`). Holds do not expire by time, so the
    /// answer depends only on what has been placed and lifted.
    #[must_use]
    pub fn is_held(&self, subject: &Subject) -> bool {
        self.holding_subject(subject).is_some()
    }

    /// Whether an active hold names the delegation tree `txn`.
    #[must_use]
    pub fn is_tree_held(&self, txn: &Txn) -> bool {
        self.holding_tree(txn).is_some()
    }
}
