//! Cumulative limits on high-impact calls (spec: *Rules that hold
//! everywhere*, "Limits are cumulative"; *What an acknowledged write
//! survives*; *Failure and recovery*, "Cumulative limits restart
//! conservatively").
//!
//! A per-call threshold decides when a call needs approval, and that is
//! policy. This module keeps the other half: a running total per user and
//! per agent over a time window, reserved in the Token Service's mint
//! transaction, so that a hundred transfers just under the per-call
//! threshold do not pass. [`RunningTotals`] is the reference model of the
//! records the Token Service keeps in PostgreSQL. A database implementation
//! must give the same answer to every call, and must make the reservation in
//! the same transaction as the mint.
//!
//! What it guarantees:
//!
//! * **The ceiling is hard.** The specification calls a cumulative payment
//!   ceiling "a hard limit … whose breach is itself the harm". An approval
//!   does not lift it: a reservation that would cross it is refused.
//! * **A reservation counts until it is released.** Only the `rejected` and
//!   `not_sent` outcomes release it. An `unknown` outcome keeps it, because
//!   the money may have moved. Only a resolution to committed or rejected
//!   changes that.
//! * **All or nothing.** A reservation is checked against the user and the
//!   agent counters together, and nothing is recorded unless both allow it.
//! * **Shares are divided, never multiplied.** Off the tenant's home cluster
//!   a ceiling is divided by `activeClusterCount`, rounded down, so the
//!   clusters' shares cannot add up to more than the ceiling.
//! * **Nothing is reserved before a rebuild.** After the loss of a tenant's
//!   home cluster, a store refuses every reservation until its totals have
//!   been rebuilt from receipts. The refusal is a dependency failure (503),
//!   not a policy decision.
//! * **No arithmetic wraps.** An overflow refuses.

use std::collections::BTreeMap;

use thiserror::Error;

/// Longest window a ceiling may use: 31 days.
pub const MAX_WINDOW_MS: u64 = 31 * 24 * 60 * 60 * 1000;

/// A ceiling on the sum of amounts over a sliding window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ceiling {
    /// Largest running total allowed, in the currency's minor units.
    pub amount: u64,
    /// Length of the window, in milliseconds.
    pub window_ms: u64,
}

impl Ceiling {
    fn valid(self) -> bool {
        self.amount > 0 && self.window_ms > 0 && self.window_ms <= MAX_WINDOW_MS
    }
}

/// One cumulative limit: a ceiling per user and a ceiling per agent, both
/// in one currency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitRule {
    rule_id: String,
    currency: String,
    per_user: Ceiling,
    per_agent: Ceiling,
}

impl LimitRule {
    /// A rule. The currency is a three-letter upper-case code.
    ///
    /// # Errors
    /// [`LimitError::InvalidRule`] for an empty or non-printable rule id, a
    /// malformed currency, a zero ceiling, or a window that is zero or longer
    /// than [`MAX_WINDOW_MS`].
    pub fn new(
        rule_id: &str,
        currency: &str,
        per_user: Ceiling,
        per_agent: Ceiling,
    ) -> Result<Self, LimitError> {
        let ok =
            is_label(rule_id) && is_currency(currency) && per_user.valid() && per_agent.valid();
        if !ok {
            return Err(LimitError::InvalidRule);
        }
        Ok(Self {
            rule_id: rule_id.to_owned(),
            currency: currency.to_owned(),
            per_user,
            per_agent,
        })
    }

    /// The rule id.
    #[must_use]
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }
}

/// Where this store sits relative to the tenant's home cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterRole {
    /// The tenant's home cluster: the whole ceiling applies.
    Home,
    /// Any other cluster: the ceiling is divided by the number of active
    /// clusters.
    Shared {
        /// `activeClusterCount`. Zero means the count is not known, and
        /// nothing is reserved.
        active_cluster_count: u32,
    },
}

impl ClusterRole {
    /// This store's share of a ceiling, or `None` when it cannot be known.
    #[must_use]
    pub fn share(self, ceiling: u64) -> Option<u64> {
        match self {
            Self::Home => Some(ceiling),
            Self::Shared {
                active_cluster_count,
            } => ceiling.checked_div(u64::from(active_cluster_count)),
        }
    }
}

/// Which counter of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counter {
    /// The end user (`sub`).
    User,
    /// The agent (its Registry identity).
    Agent,
}

/// A reservation asked for in a mint transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reservation<'a> {
    /// The dispatch intent's operation id. One operation reserves once.
    pub op_id: &'a str,
    /// The tenant.
    pub tenant: &'a str,
    /// The end user (`sub`).
    pub user: &'a str,
    /// The agent's Registry identity.
    pub agent: &'a str,
    /// The call's amount in the currency's minor units.
    pub amount: u64,
    /// The call's currency.
    pub currency: &'a str,
}

/// The outcome that closes a dispatch intent (spec: *Dispatch intents and
/// outcomes*), as it affects a reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settlement {
    /// The backend confirmed the action: the amount stays counted.
    Committed,
    /// The backend refused and nothing changed: the reservation is released.
    Rejected,
    /// Nothing left the enforcement point: the reservation is released.
    NotSent,
    /// Sent with no answer: the amount stays counted until resolved.
    Unknown,
}

/// What a successful [`RunningTotals::reserve`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserved {
    /// The amount is now counted.
    New,
    /// This operation already holds the same reservation. Nothing was added.
    AlreadyHeld,
}

/// A record read back from receipts when running totals are rebuilt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuiltEntry {
    /// The operation id.
    pub op_id: String,
    /// The tenant.
    pub tenant: String,
    /// The end user.
    pub user: String,
    /// The agent.
    pub agent: String,
    /// The rule the reservation was made under.
    pub rule_id: String,
    /// The currency.
    pub currency: String,
    /// The amount in minor units.
    pub amount: u64,
    /// When it was reserved, in Unix milliseconds.
    pub at_ms: u64,
    /// The recorded outcome. `None` (an intent with no outcome yet) counts
    /// as reserved.
    pub settlement: Option<Settlement>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Reserved,
    Unknown,
    Committed,
    Released,
}

impl State {
    fn counts(self) -> bool {
        !matches!(self, Self::Released)
    }

    fn after(self, settlement: Settlement) -> Option<Self> {
        let next = match settlement {
            Settlement::Committed => Self::Committed,
            Settlement::Rejected | Settlement::NotSent => Self::Released,
            Settlement::Unknown => Self::Unknown,
        };
        match (self, settlement) {
            (Self::Reserved, _) => Some(next),
            // A sent call is resolved by a person or a status call: it
            // happened, or the backend confirms nothing changed. It cannot
            // become "not sent".
            (Self::Unknown, Settlement::Committed | Settlement::Rejected | Settlement::Unknown) => {
                Some(next)
            }
            // A committed action is never reported as failed, and a released
            // one is never counted again. Repeating the same outcome is fine.
            (Self::Committed, Settlement::Committed) => Some(Self::Committed),
            (Self::Released, Settlement::Rejected | Settlement::NotSent) => Some(Self::Released),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    tenant: String,
    user: String,
    agent: String,
    rule_id: String,
    currency: String,
    amount: u64,
    at_ms: u64,
    state: State,
}

impl Entry {
    fn same_request(&self, rule: &LimitRule, r: &Reservation<'_>) -> bool {
        self.tenant == r.tenant
            && self.user == r.user
            && self.agent == r.agent
            && self.rule_id == rule.rule_id
            && self.currency == r.currency
            && self.amount == r.amount
    }
}

/// Running totals for one tenant's high-impact limits on one cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningTotals {
    entries: BTreeMap<String, Entry>,
    serving: bool,
}

impl Default for RunningTotals {
    fn default() -> Self {
        Self::new()
    }
}

impl RunningTotals {
    /// An empty store that serves at once: a tenant's first home.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            serving: true,
        }
    }

    /// A store that refuses every reservation until [`Self::rebuild`]: a
    /// surviving cluster, a new home or a restored cluster.
    #[must_use]
    pub fn awaiting_rebuild() -> Self {
        Self {
            entries: BTreeMap::new(),
            serving: false,
        }
    }

    /// Stops serving until the totals are rebuilt, for example when the
    /// tenant's home cluster is lost.
    pub fn require_rebuild(&mut self) {
        self.serving = false;
    }

    /// Whether reservations are served.
    #[must_use]
    pub fn is_serving(&self) -> bool {
        self.serving
    }

    /// Replaces the totals with those read from receipts, then serves.
    /// Nothing changes unless every entry is valid.
    ///
    /// # Errors
    /// [`LimitError::AlreadyServing`] when the store is serving, so totals
    /// made since are never overwritten. [`LimitError::InvalidReservation`]
    /// for an entry with an empty field or a zero amount, or two different
    /// entries under one operation id.
    pub fn rebuild(
        &mut self,
        receipts: impl IntoIterator<Item = RebuiltEntry>,
    ) -> Result<(), LimitError> {
        if self.serving {
            return Err(LimitError::AlreadyServing);
        }
        let mut entries = BTreeMap::new();
        for r in receipts {
            let valid = [&r.op_id, &r.tenant, &r.user, &r.agent, &r.rule_id]
                .iter()
                .all(|s| is_label(s))
                && is_currency(&r.currency)
                && r.amount > 0;
            if !valid {
                return Err(LimitError::InvalidReservation);
            }
            let state = match r.settlement {
                None => State::Reserved,
                Some(s) => State::Reserved
                    .after(s)
                    .ok_or(LimitError::InvalidReservation)?,
            };
            let entry = Entry {
                tenant: r.tenant,
                user: r.user,
                agent: r.agent,
                rule_id: r.rule_id,
                currency: r.currency,
                amount: r.amount,
                at_ms: r.at_ms,
                state,
            };
            if entries
                .insert(r.op_id, entry.clone())
                .is_some_and(|previous| previous != entry)
            {
                return Err(LimitError::InvalidReservation);
            }
        }
        self.entries = entries;
        self.serving = true;
        Ok(())
    }

    /// Reserves an amount against a rule's user and agent counters.
    ///
    /// # Errors
    /// * [`LimitError::NotRebuilt`] and [`LimitError::ClusterCountUnknown`]
    ///   are dependency failures.
    /// * [`LimitError::CeilingExceeded`], [`LimitError::Overflow`],
    ///   [`LimitError::CurrencyMismatch`], [`LimitError::InvalidReservation`]
    ///   and [`LimitError::OpConflict`] refuse the mint.
    pub fn reserve(
        &mut self,
        rule: &LimitRule,
        role: ClusterRole,
        r: &Reservation<'_>,
        now_ms: u64,
    ) -> Result<Reserved, LimitError> {
        if !self.serving {
            return Err(LimitError::NotRebuilt);
        }
        let valid = [r.op_id, r.tenant, r.user, r.agent]
            .iter()
            .all(|s| is_label(s))
            && r.amount > 0;
        if !valid {
            return Err(LimitError::InvalidReservation);
        }
        if r.currency != rule.currency {
            return Err(LimitError::CurrencyMismatch);
        }
        if let Some(existing) = self.entries.get(r.op_id) {
            // A retried mint for the same operation holds what it already
            // holds. Anything else reusing the id is refused: an operation
            // that was sent or released does not reserve again.
            return if existing.state == State::Reserved && existing.same_request(rule, r) {
                Ok(Reserved::AlreadyHeld)
            } else {
                Err(LimitError::OpConflict)
            };
        }
        for (counter, ceiling) in [
            (Counter::User, rule.per_user),
            (Counter::Agent, rule.per_agent),
        ] {
            let id = match counter {
                Counter::User => r.user,
                Counter::Agent => r.agent,
            };
            let share = role
                .share(ceiling.amount)
                .ok_or(LimitError::ClusterCountUnknown)?;
            let total = self.total(rule, counter, r.tenant, id, ceiling.window_ms, now_ms)?;
            let after = total.checked_add(r.amount).ok_or(LimitError::Overflow)?;
            if after > share {
                return Err(LimitError::CeilingExceeded);
            }
        }
        self.entries.insert(
            r.op_id.to_owned(),
            Entry {
                tenant: r.tenant.to_owned(),
                user: r.user.to_owned(),
                agent: r.agent.to_owned(),
                rule_id: rule.rule_id.clone(),
                currency: r.currency.to_owned(),
                amount: r.amount,
                at_ms: now_ms,
                state: State::Reserved,
            },
        );
        Ok(Reserved::New)
    }

    /// Applies the outcome that closed an operation's dispatch intent.
    ///
    /// # Errors
    /// [`LimitError::UnknownOp`] when nothing was reserved under the id.
    /// [`LimitError::SettlementConflict`] when the outcome contradicts the
    /// recorded one, such as a committed action reported as failed.
    pub fn settle(&mut self, op_id: &str, settlement: Settlement) -> Result<(), LimitError> {
        let entry = self.entries.get_mut(op_id).ok_or(LimitError::UnknownOp)?;
        entry.state = entry
            .state
            .after(settlement)
            .ok_or(LimitError::SettlementConflict)?;
        Ok(())
    }

    /// The running total of one counter now, as the approver's page shows
    /// it.
    ///
    /// # Errors
    /// [`LimitError::NotRebuilt`] before a rebuild, because the total would
    /// be too low. [`LimitError::Overflow`] if the sum does not fit.
    pub fn running_total(
        &self,
        rule: &LimitRule,
        counter: Counter,
        tenant: &str,
        id: &str,
        now_ms: u64,
    ) -> Result<u64, LimitError> {
        if !self.serving {
            return Err(LimitError::NotRebuilt);
        }
        let window_ms = match counter {
            Counter::User => rule.per_user.window_ms,
            Counter::Agent => rule.per_agent.window_ms,
        };
        self.total(rule, counter, tenant, id, window_ms, now_ms)
    }

    fn total(
        &self,
        rule: &LimitRule,
        counter: Counter,
        tenant: &str,
        id: &str,
        window_ms: u64,
        now_ms: u64,
    ) -> Result<u64, LimitError> {
        self.entries
            .values()
            .filter(|e| {
                e.state.counts()
                    && e.tenant == tenant
                    && e.rule_id == rule.rule_id
                    && e.currency == rule.currency
                    && match counter {
                        Counter::User => e.user == id,
                        Counter::Agent => e.agent == id,
                    }
                    // An entry stamped later than `now` (a clock that went
                    // back) still counts.
                    && e.at_ms.saturating_add(window_ms) > now_ms
            })
            .try_fold(0_u64, |sum, e| sum.checked_add(e.amount))
            .ok_or(LimitError::Overflow)
    }
}

fn is_currency(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|b| b.is_ascii_uppercase())
}

fn is_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_graphic())
}

/// Why a cumulative limit refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LimitError {
    /// The rule is malformed.
    #[error("invalid limit rule")]
    InvalidRule,
    /// A reservation or rebuilt entry has an empty field or a zero amount.
    #[error("invalid reservation")]
    InvalidReservation,
    /// The call's currency is not the rule's.
    #[error("currency does not match the limit")]
    CurrencyMismatch,
    /// The call would take a running total over its ceiling.
    #[error("cumulative limit reached")]
    CeilingExceeded,
    /// A sum does not fit in 64 bits.
    #[error("amount overflow")]
    Overflow,
    /// The operation id already reserved something else, or was settled.
    #[error("operation id already used")]
    OpConflict,
    /// Nothing was reserved under this operation id.
    #[error("unknown operation")]
    UnknownOp,
    /// The outcome contradicts the one recorded.
    #[error("outcome conflicts with the recorded outcome")]
    SettlementConflict,
    /// The store has not rebuilt its totals since the home cluster was lost.
    #[error("running totals not rebuilt")]
    NotRebuilt,
    /// The number of active clusters is not known.
    #[error("active cluster count unknown")]
    ClusterCountUnknown,
    /// A rebuild was asked of a store that is already serving.
    #[error("running totals already serving")]
    AlreadyServing,
}

impl LimitError {
    /// Whether this is a dependency failure (503) rather than a refusal
    /// (403). The two are never turned into each other.
    #[must_use]
    pub fn is_dependency(self) -> bool {
        matches!(self, Self::NotRebuilt | Self::ClusterCountUnknown)
    }
}
