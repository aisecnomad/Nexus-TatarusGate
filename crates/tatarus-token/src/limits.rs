//! Cumulative limits on high-impact calls: the running totals the Token
//! Service reserves in its mint transaction (specification, *High-impact
//! actions*, "Limits are cumulative", and gate 7 of the request lifecycle).
//!
//! A per-call threshold decides which call needs approval, and that is
//! policy's. A cumulative limit is the other half: a ceiling on the sum of
//! what the calls under it spend over a sliding window, so that a hundred
//! transfers just under the threshold do not pass. The specification calls a
//! cumulative payment ceiling a hard limit, "one whose breach is itself the
//! harm", so no approval lifts it: a call that would take a running total
//! over its ceiling is refused.
//!
//! [`mint`](crate::mint) reserves a call against every limit it is under in
//! the same commit as the tree's record, on the condition that no running
//! total it read has changed. Two calls that each fit alone and not together
//! therefore never both mint, whichever replicas or trees they come through.
//!
//! What this module decides, and the store must keep to:
//!
//! - **What counts.** A reservation counts from the mint until the outcome of
//!   its call releases it. Only `rejected` and `not_sent` release one. A call
//!   whose outcome is unknown may have moved the money, so it keeps counting
//!   ([`Standing::after`]).
//! - **The window.** A reservation counts while less than the limit's window
//!   has passed since it was made. One stamped later than the time of the
//!   check, after a clock was set back, still counts.
//! - **The sum.** Every addition is checked. A sum that does not fit is over
//!   any ceiling.
//!
//! # Not in this module
//!
//! - **Which limits a call is under.** The Token Service maps the Registry's
//!   limit on the tool, and policy's limits, to [`Limit`]s, and reads the
//!   amount from the canonical request. The mint parses no arguments.
//! - **More than one cluster.** A store answers [`TotalsRead::NotServing`]
//!   while it is not the tenant's home for these totals, or has not rebuilt
//!   them from receipts after the home was lost (specification, *Failure and
//!   recovery*, "Cumulative limits restart conservatively"). Nothing is then
//!   reserved, and the call is answered with 503. Serving a share of a
//!   ceiling divided by `activeClusterCount` is not built.

use std::time::Duration;

use tatarus_core::{BackendName, OperationId, Outcome, Sha256Digest, Subject, UnixMillis};

use crate::Version;

/// The most cumulative limits one call may be under. Each one is a read and a
/// condition of the commit, so the work one call can cause stays bounded.
pub const MAX_LIMITS: usize = 8;

/// The longest name a limit may have, in bytes. The longest name of a
/// tool's limit, `tool:` with the longest namespace, backend and tool names,
/// is 261 bytes.
pub const MAX_LIMIT_ID_LEN: usize = 320;

/// The name of a cumulative limit: which calls it covers.
///
/// The Token Service chooses it, for example the tool's backend and name for
/// the Registry's limit on that tool, or a rule's name for a limit policy
/// sets. Where one store keeps more than one tenant's totals, the name
/// includes the tenant, so that tenants never share a total.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LimitId(String);

impl LimitId {
    /// A name of 1 to [`MAX_LIMIT_ID_LEN`] printable ASCII characters, with no
    /// space.
    ///
    /// # Errors
    /// [`LimitError::InvalidId`] for any other text.
    pub fn parse(name: &str) -> Result<Self, LimitError> {
        let acceptable = !name.is_empty()
            && name.len() <= MAX_LIMIT_ID_LEN
            && name.bytes().all(|b| b.is_ascii_graphic());
        if acceptable {
            Ok(Self(name.to_owned()))
        } else {
            Err(LimitError::InvalidId)
        }
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whose calls a running total adds up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Counter {
    /// One user's calls: the tree's `sub`, whichever agent makes them.
    User,
    /// One agent's calls: the Registry entry that asks for the token, for
    /// whichever user.
    Agent,
    /// Every call under the limit, whoever makes it.
    ///
    /// The Registry's limit on a tool never sets one ([`ToolLimit`](crate::ToolLimit)):
    /// under one ceiling it would bind before the user's and the agent's
    /// totals, and one user could spend every user's share. A limit of this
    /// counter is set only on purpose, with a ceiling of its own.
    Overall,
}

/// A ceiling on what the calls under a limit spend over a sliding window, for
/// one [`Counter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limit {
    id: LimitId,
    counter: Counter,
    ceiling: u64,
    window: Duration,
}

impl Limit {
    /// A limit: the running total of each holder that `counter` names may not
    /// exceed `ceiling`, in the amount's minor units, over the last `window`.
    ///
    /// A ceiling of zero refuses every call under the limit.
    ///
    /// # Errors
    /// [`LimitError::EmptyWindow`] for a window of no length, under which no
    /// reservation would ever count.
    pub fn new(
        id: LimitId,
        counter: Counter,
        ceiling: u64,
        window: Duration,
    ) -> Result<Self, LimitError> {
        if window.is_zero() {
            return Err(LimitError::EmptyWindow);
        }
        Ok(Self {
            id,
            counter,
            ceiling,
            window,
        })
    }

    /// The limit's name.
    #[must_use]
    pub fn id(&self) -> &LimitId {
        &self.id
    }

    /// Whose calls it adds up.
    #[must_use]
    pub fn counter(&self) -> Counter {
        self.counter
    }

    /// The largest a running total may become.
    #[must_use]
    pub fn ceiling(&self) -> u64 {
        self.ceiling
    }

    /// How far back a running total reaches.
    #[must_use]
    pub fn window(&self) -> Duration {
        self.window
    }

    /// The key of the running total this limit keeps for a call by `agent`
    /// for `user`.
    #[must_use]
    pub fn key(&self, user: &Subject, agent: &BackendName) -> TotalKey {
        let holder = match self.counter {
            Counter::User => Holder::User(user.clone()),
            Counter::Agent => Holder::Agent(agent.clone()),
            Counter::Overall => Holder::Overall,
        };
        TotalKey {
            limit: self.id.clone(),
            holder,
        }
    }

    /// The running total in `total` at `now`, as an approver's page shows it,
    /// or `None` when the sum does not fit in 64 bits.
    #[must_use]
    pub fn running_total(&self, total: &Total, now: UnixMillis) -> Option<u64> {
        total
            .reservations
            .iter()
            .filter(|r| r.counts_at(now, self.window))
            .try_fold(0_u64, |sum, r| sum.checked_add(r.amount))
    }

    /// Whether `amount` more fits under the ceiling, given the running total
    /// in `total` at `now`.
    #[must_use]
    pub fn admits(&self, total: &Total, amount: u64, now: UnixMillis) -> bool {
        self.running_total(total, now)
            .and_then(|sum| sum.checked_add(amount))
            .is_some_and(|after| after <= self.ceiling)
    }
}

/// Whose running total, under one limit.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Holder {
    /// One user's.
    User(Subject),
    /// One agent's.
    Agent(BackendName),
    /// The limit's own, over every call under it.
    Overall,
}

/// The key a running total is kept under.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TotalKey {
    /// The limit.
    pub limit: LimitId,
    /// Whose total.
    pub holder: Holder,
}

/// Where a reservation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Standing {
    /// Made by a mint. The call's outcome is not recorded yet.
    Reserved,
    /// The call was sent and no answer came. It may have spent.
    Unknown,
    /// The backend confirmed the call.
    Committed,
    /// The call was rejected, or never sent. It spent nothing.
    Released,
}

impl Standing {
    /// Whether the reservation counts toward its running totals.
    #[must_use]
    pub const fn counts(self) -> bool {
        !matches!(self, Self::Released)
    }

    /// The standing after the outcome that closed the call's dispatch
    /// intent, or `None` when the outcome contradicts what is recorded.
    ///
    /// A reservation takes any outcome. An unknown outcome is later resolved
    /// to committed or rejected, or stays unknown; a sent call never becomes
    /// "not sent". A committed call is never reported as failed, and a
    /// released reservation never counts again. Repeating the outcome already
    /// recorded changes nothing.
    #[must_use]
    pub const fn after(self, outcome: Outcome) -> Option<Self> {
        match (self, outcome) {
            (Self::Reserved | Self::Unknown | Self::Committed, Outcome::Committed) => {
                Some(Self::Committed)
            }
            (Self::Reserved | Self::Unknown, Outcome::Unknown) => Some(Self::Unknown),
            (Self::Reserved | Self::Unknown | Self::Released, Outcome::Rejected)
            | (Self::Reserved | Self::Released, Outcome::NotSent) => Some(Self::Released),
            (Self::Unknown, Outcome::NotSent)
            | (Self::Committed, Outcome::Rejected | Outcome::NotSent | Outcome::Unknown)
            | (Self::Released, Outcome::Committed | Outcome::Unknown) => None,
        }
    }
}

/// One reservation, as the store keeps it under each of its running totals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    /// The operation of the call's dispatch intent. One operation reserves
    /// once.
    pub operation: OperationId,
    /// What the call spends, in the minor units of its limits.
    pub amount: u64,
    /// When the mint made it.
    pub at: UnixMillis,
    /// Where it stands.
    pub standing: Standing,
}

impl Reservation {
    fn counts_at(&self, now: UnixMillis, window: Duration) -> bool {
        self.standing.counts() && now.since(self.at) < window
    }
}

/// One running total as read: its key, its version and the reservations
/// under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Total {
    /// The key it is kept under. The mint matches each total to a limit by
    /// its key, never by its place in the answer.
    pub key: TotalKey,
    /// The version of the total. The store changes it whenever it adds a
    /// reservation under the total; a commit names the version it read.
    pub version: Version,
    /// The reservations under the total that may count. The store may leave
    /// out a released one, or one made before the earliest time the read
    /// names. It may never leave out any other: a missing reservation lowers
    /// the total, which fails open.
    pub reservations: Vec<Reservation>,
}

/// What a read of running totals found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TotalsRead {
    /// Exactly one total for each key asked for, and no other.
    Serving(Vec<Total>),
    /// The store does not serve these totals now: it is not the tenant's
    /// home for them, or has not rebuilt them from receipts. Nothing may be
    /// reserved, and the call is answered with 503.
    NotServing,
}

/// What a call spends, where it is under a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spend<'a> {
    /// The operation of the call's dispatch intent, written to the Receipt
    /// WAL before the mint.
    pub operation: &'a OperationId,
    /// The amount, in the minor units of the limits, as the Token Service
    /// read it from the canonical request.
    pub amount: u64,
    /// The digest of the canonical request the amount was read from: the
    /// bytes that will be forwarded. The mint refuses the call unless it is
    /// the request digest of the call's dispatch intent.
    /// [`ToolLimit::spend`](crate::ToolLimit::spend) reads the amount and
    /// takes the digest from one slice of bytes.
    pub request: Sha256Digest,
}

/// Why a limit could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LimitError {
    /// The limit's name is empty, too long, or not printable ASCII.
    #[error("invalid limit name")]
    InvalidId,
    /// The window has no length.
    #[error("the limit's window has no length")]
    EmptyWindow,
}
