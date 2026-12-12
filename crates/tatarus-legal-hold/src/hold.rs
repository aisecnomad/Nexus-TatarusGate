//! A hold, what it names, and who placed it.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_core::{PersonId, SpiffeId, Subject, Txn, UnixMillis};

use crate::error::LegalHoldError;

/// The most subjects and trees one hold may name.
///
/// A hold is a deliberate act that names specific parties to a matter; a hold
/// over thousands of subjects is a retention-policy change wearing a hold's
/// clothes and should be made as one.
pub const MAX_TARGETS_PER_HOLD: usize = 256;

/// The longest reason text, in bytes. Long enough for a case reference and a
/// sentence; short enough that a receipt stays small.
pub const MAX_REASON_BYTES: usize = 1_024;

/// Identifies one hold within a register.
///
/// Identifiers are assigned in order of placement, starting at 1, and are
/// never reused within a register. They are stable across lifting and
/// pruning, so a receipt that names one can always be matched to the hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HoldId(u64);

impl HoldId {
    /// Wraps a sequence number. Exposed so a receipt read back from storage
    /// can be matched against a register; registers assign their own.
    #[must_use]
    pub const fn from_u64(n: u64) -> Self {
        Self(n)
    }

    /// The sequence number.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for HoldId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "hold-{}", self.0)
    }
}

/// What a hold names: a data subject or a delegation tree.
///
/// A hold on a subject suspends deletion of every record whose `sub` is that
/// subject and suspends the subject's erasure; a hold on a tree suspends
/// deletion of every record carrying that tree's `txn`. Serialised as
/// `{"type":"subject","id":"usr_..."}` or `{"type":"tree","id":"del-..."}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum HoldTarget {
    /// Every record of, and the erasure of, this subject.
    Subject(Subject),
    /// Every record of this delegation tree.
    Tree(Txn),
}

/// Who placed or lifted a hold.
///
/// The embedding service derives this identity from the authenticated session.
/// Only people enrolled as tenant compliance reviewers may administer holds.
/// Workloads remain representable for explicit refusals and historical evidence.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum Actor {
    /// A person in an administrative, legal or compliance role.
    Person(PersonId),
    /// A workload acting under its own identity, such as a compliance service.
    Workload(SpiffeId),
}

impl Actor {
    /// The identity as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Person(p) => p.as_str(),
            Self::Workload(w) => w.as_str(),
        }
    }
}

impl fmt::Display for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a hold was placed: a case reference or a sentence, at most
/// [`MAX_REASON_BYTES`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HoldReason(String);

impl HoldReason {
    /// Accepts a reason of at most [`MAX_REASON_BYTES`] bytes.
    ///
    /// # Errors
    /// [`LegalHoldError::ReasonTooLong`] when it is longer.
    pub fn new(reason: &str) -> Result<Self, LegalHoldError> {
        if reason.len() > MAX_REASON_BYTES {
            return Err(LegalHoldError::ReasonTooLong {
                max: MAX_REASON_BYTES,
                given: reason.len(),
            });
        }
        Ok(Self(reason.to_owned()))
    }

    /// The reason as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HoldReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A request to place a hold: what it names and why.
///
/// Constructing one checks the bounds, so a `HoldSpec` is always valid: it
/// names between one and [`MAX_TARGETS_PER_HOLD`] distinct targets, sorted,
/// and its reason fits. Sorting and de-duplicating here is what makes the
/// receipt's canonical bytes independent of the order a caller listed the
/// targets in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldSpec {
    names: Vec<HoldTarget>,
    reason: HoldReason,
}

impl HoldSpec {
    /// Builds a specification from the targets and the reason.
    ///
    /// # Errors
    /// [`LegalHoldError::Empty`] when no target is given,
    /// [`LegalHoldError::TooManyTargets`] when more than
    /// [`MAX_TARGETS_PER_HOLD`] distinct targets are given, and
    /// [`LegalHoldError::ReasonTooLong`] when the reason is too long.
    pub fn new(
        targets: impl IntoIterator<Item = HoldTarget>,
        reason: &str,
    ) -> Result<Self, LegalHoldError> {
        let reason = HoldReason::new(reason)?;
        let mut distinct = BTreeSet::new();
        for target in targets {
            distinct.insert(target);
            if distinct.len() > MAX_TARGETS_PER_HOLD {
                return Err(LegalHoldError::TooManyTargets {
                    max: MAX_TARGETS_PER_HOLD,
                    given: distinct.len(),
                });
            }
        }
        if distinct.is_empty() {
            return Err(LegalHoldError::Empty);
        }
        let names = distinct.into_iter().collect();
        Ok(Self { names, reason })
    }

    /// The distinct targets, sorted.
    #[must_use]
    pub fn names(&self) -> &[HoldTarget] {
        &self.names
    }

    /// The reason.
    #[must_use]
    pub fn reason(&self) -> &HoldReason {
        &self.reason
    }

    pub(crate) fn into_parts(self) -> (Vec<HoldTarget>, HoldReason) {
        (self.names, self.reason)
    }
}

/// The first independent approval for one active hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endorsement {
    /// Authenticated first reviewer.
    pub by: Actor,
    /// Trusted time of the first review.
    pub at: UnixMillis,
}

/// Both decisions that lifted the hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lift {
    /// Independent approval rechecked at release.
    pub endorsement: Endorsement,
    /// Who lifted the hold.
    pub by: Actor,
    /// When it was lifted.
    pub at: UnixMillis,
}

/// A hold as the register keeps it.
///
/// A hold is active from the moment it is placed until it is lifted. It has
/// no expiry of its own: time never ends a hold, only two distinct authorized
/// compliance reviewers can lift it. Once lifted it stays in the register as a record, with
/// `lifted` set, and names nothing for the purposes of retention or erasure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hold {
    hold_id: HoldId,
    names: Vec<HoldTarget>,
    placed_by: Actor,
    placed_at: UnixMillis,
    reason: HoldReason,
    lifted: Option<Lift>,
}

impl Hold {
    pub(crate) fn new(
        hold_id: HoldId,
        names: Vec<HoldTarget>,
        placed_by: Actor,
        placed_at: UnixMillis,
        reason: HoldReason,
    ) -> Self {
        Self {
            hold_id,
            names,
            placed_by,
            placed_at,
            reason,
            lifted: None,
        }
    }

    pub(crate) fn set_lifted(&mut self, lift: Lift) {
        self.lifted = Some(lift);
    }

    /// The hold's identifier.
    #[must_use]
    pub fn hold_id(&self) -> HoldId {
        self.hold_id
    }

    /// The distinct subjects and trees the hold names, sorted.
    #[must_use]
    pub fn names(&self) -> &[HoldTarget] {
        &self.names
    }

    /// Who placed the hold.
    #[must_use]
    pub fn placed_by(&self) -> &Actor {
        &self.placed_by
    }

    /// When the hold was placed.
    #[must_use]
    pub fn placed_at(&self) -> UnixMillis {
        self.placed_at
    }

    /// Why the hold was placed.
    #[must_use]
    pub fn reason(&self) -> &HoldReason {
        &self.reason
    }

    /// The lifting, once the hold has been lifted.
    #[must_use]
    pub fn lifted(&self) -> Option<&Lift> {
        self.lifted.as_ref()
    }

    /// Whether the hold still suspends deletion and erasure.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.lifted.is_none()
    }

    /// Whether the hold names this target and is still active.
    #[must_use]
    pub fn holds(&self, target: &HoldTarget) -> bool {
        self.is_active() && self.names.binary_search(target).is_ok()
    }
}
