//! Deep-path capacity: reservation by reason, per-tenant reserved concurrency,
//! weighted fair queueing and admission control (`INS-198..207`).
//!
//! The deep-path auditor is the slowest thing on the request path and the
//! scarcest. This module decides which audit runs when there are more audits
//! than slots, and what the others are told. It runs no audit and holds no
//! clock: the caller submits an audit, is told to start it, wait, hand out a
//! pending ticket or do without, and reports back when it ends. Every
//! timestamp is the caller's.
//!
//! # What it keeps
//!
//! - **A reservation is honoured at once.** A tenant whose audits in flight
//!   for a reason are below its reservation for that reason starts the next
//!   one immediately. When no slot is free, a slot another audit borrowed is
//!   taken back: that audit is stopped and queued again
//!   ([`CapacityEvent::Preempted`]). The slot is taken from the lowest reason
//!   first, so an uncertain-band audit gives way before a tainted-tree one,
//!   and a high-impact one last (`INS-198`, `INS-202`, `INS-203`).
//! - **Spare capacity is shared by weight.** A slot no reservation claims
//!   goes to the tenant that has had the least spare service for its weight
//!   (start-time fair queueing over tenants). Inside one tenant the highest
//!   reason goes first, oldest first (`INS-204`, `INS-205`).
//! - **A high-impact audit is never shed.** Shedding is what happens to an
//!   audit that will not run: the item has had the fast path only and its
//!   tree is tainted ([`handle_inline_timeout_or_shed`](crate::handle_inline_timeout_or_shed),
//!   `INS-199`, `INS-200`). Only [`AuditReason::TaintedTree`] and
//!   [`AuditReason::UncertainBand`] audits can end that way. A high-impact
//!   audit that cannot even be queued is [`Admission::Refused`], which the
//!   caller answers as a deep-path outage
//!   ([`handle_deep_path_outage`](crate::handle_deep_path_outage)): approval
//!   or `503`, never a pass.
//! - **Back-pressure is honest.** A hold-mode call that could not finish
//!   inside the hold deadline, by the tenant's own queue and reservation, is
//!   given its pending ticket at once ([`Admission::PendingNow`]) and not
//!   after 2,000 ms of waiting (`INS-206`). The share of hold-mode calls
//!   answered with a pending ticket is counted per tenant (`INS-207`).
//! - **Every bound is explicit.** Slots, the queue of one tenant, the queue
//!   of all tenants, the number of tenants tracked, how long an audit may
//!   hold a slot, and how long a pending audit may wait are all limits of
//!   the configuration. Nothing grows with the traffic.
//!
//! # Where the specification leaves a choice
//!
//! - **Reason of an audit nobody is at risk for.** The specification names
//!   three reasons. An audit a route or a policy asks for on an untainted
//!   tree, with no high-impact class and no uncertain score, has none of
//!   them. It is placed with the uncertain band, the lowest reason. Being
//!   shed only taints the tree, so the placement cannot allow anything.
//! - **Between tenants, weight comes before reason.** "High-impact first" is
//!   kept inside a tenant, in the order slots are reclaimed, and in what can
//!   be shed. Between tenants spare capacity goes by weight alone. The other
//!   reading, reason first across all tenants, would let a tenant that is
//!   high-impact by definition take every spare slot from the others, which
//!   is the case weighted sharing is there to prevent.
//! - **`INS-Q4`, the hold budget.** The hold budget is read as the hold
//!   deadline. The wait is estimated from the tenant's own figures only: with
//!   `p` audits of this reason or a higher one queued for the tenant, this
//!   one included, `g` reserved slots for the reason (one when it reserves
//!   none) and a calibrated audit time `d`, the audit is expected to finish
//!   within `(ceil(p / g) + 1) * d`. The estimate ignores spare capacity the
//!   tenant may also get, so it errs towards the pending ticket.
//! - **Reclaim is preemptive.** "Reclaimed on demand" is read as taking the
//!   slot back now. Waiting for a borrowed audit to finish would make the
//!   owner queue behind the borrower.
//!
//! # What this module does not do
//!
//! It does not run the auditor, mint the pending ticket or write the taint.
//! It tells the caller which of those to do. It keeps no state across a
//! restart: audits in flight when the process stops are the caller's to
//! resubmit or to answer as an outage.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::UnixMillis;
use thiserror::Error;

use crate::router::{
    DEFAULT_HOLD_DEADLINE, DEFAULT_INLINE_DEADLINE, DEFAULT_PENDING_TICKET_TTL, DeepPathMode,
    EscalationTrigger,
};

/// Default bound on the audits one tenant may have queued.
pub const DEFAULT_MAX_QUEUED_PER_TENANT: usize = 256;

/// Default bound on the audits queued for all tenants together.
pub const DEFAULT_MAX_QUEUED_AUDITS: usize = 4_096;

/// Default bound on the tenants tracked at once.
pub const DEFAULT_MAX_CAPACITY_TENANTS: usize = 4_096;

/// Default bound on how long one audit may hold a slot.
pub const DEFAULT_MAX_AUDIT_RUNTIME: Duration = Duration::from_secs(30);

/// Longest tenant name the scheduler keeps, in bytes.
pub const MAX_CAPACITY_TENANT_BYTES: usize = 256;

/// Why an audit was asked for, in the order capacity is reserved (`INS-198`).
///
/// The order of the variants is the priority: a smaller value is served
/// first and gives its slot back last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditReason {
    /// The tool belongs to a high-impact action class.
    HighImpact,
    /// The tree is tainted, or its taint is unknown.
    TaintedTree,
    /// A fast-path score fell in the uncertain band, or a route or policy
    /// asked for the audit and nothing higher applies.
    UncertainBand,
}

impl AuditReason {
    /// Every reason, highest priority first.
    pub const BY_PRIORITY: [Self; 3] = [Self::HighImpact, Self::TaintedTree, Self::UncertainBand];

    /// The highest reason among the router's triggers, or `None` for no
    /// trigger (the call stays on the fast path).
    #[must_use]
    pub fn from_triggers(triggers: &[EscalationTrigger]) -> Option<Self> {
        triggers
            .iter()
            .map(|trigger| match trigger {
                EscalationTrigger::HighImpactAction => Self::HighImpact,
                EscalationTrigger::TaintedTree => Self::TaintedTree,
                EscalationTrigger::UncertainFastPathScore
                | EscalationTrigger::RouteAlways
                | EscalationTrigger::PolicyRequestedAudit => Self::UncertainBand,
            })
            .min()
    }

    /// Whether an audit for this reason may be shed (`INS-199`). A
    /// high-impact audit may not: it is audited, held for approval or
    /// refused.
    #[must_use]
    pub const fn can_be_shed(self) -> bool {
        !matches!(self, Self::HighImpact)
    }
}

/// One value for each [`AuditReason`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PerReason<T> {
    /// For [`AuditReason::HighImpact`].
    pub high_impact: T,
    /// For [`AuditReason::TaintedTree`].
    pub tainted_tree: T,
    /// For [`AuditReason::UncertainBand`].
    pub uncertain_band: T,
}

impl<T> PerReason<T> {
    /// The value for `reason`.
    #[must_use]
    pub const fn get(&self, reason: AuditReason) -> &T {
        match reason {
            AuditReason::HighImpact => &self.high_impact,
            AuditReason::TaintedTree => &self.tainted_tree,
            AuditReason::UncertainBand => &self.uncertain_band,
        }
    }

    const fn get_mut(&mut self, reason: AuditReason) -> &mut T {
        match reason {
            AuditReason::HighImpact => &mut self.high_impact,
            AuditReason::TaintedTree => &mut self.tainted_tree,
            AuditReason::UncertainBand => &mut self.uncertain_band,
        }
    }
}

impl PerReason<u32> {
    /// The three values added up.
    #[must_use]
    pub fn total(&self) -> u64 {
        u64::from(self.high_impact)
            .saturating_add(u64::from(self.tainted_tree))
            .saturating_add(u64::from(self.uncertain_band))
    }
}

impl PerReason<u64> {
    /// The three values added up, saturating.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.high_impact
            .saturating_add(self.tainted_tree)
            .saturating_add(self.uncertain_band)
    }
}

/// What one tenant is guaranteed and how spare capacity is shared with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantShare {
    /// Audits in flight guaranteed to the tenant for each reason (`INS-202`).
    pub reserved: PerReason<u32>,
    /// The tenant's weight for capacity beyond the reservations (`INS-204`).
    /// At least 1.
    pub weight: u16,
}

/// The limits of a [`DeepPathCapacity`].
///
/// There is no default for [`CapacityConfig::expected_audit`]: it is measured
/// per deployment with the auditor that deployment runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityConfig {
    /// Audits the deep-path service runs at once.
    pub total_slots: u32,
    /// Tenants with a reservation or a weight of their own.
    pub tenants: BTreeMap<String, TenantShare>,
    /// The weight of a tenant that is not listed. Such a tenant has no
    /// reservation.
    pub unlisted_weight: u16,
    /// How long one audit is expected to take, for admission control
    /// (`INS-206`).
    pub expected_audit: Duration,
    /// How long a hold-mode call waits for its verdict before it is given a
    /// pending ticket. Also the hold budget of admission control.
    pub hold_deadline: Duration,
    /// How long an inline-mode call waits before it goes on with the fast
    /// path only and a tainted tree.
    pub inline_deadline: Duration,
    /// How long one audit may hold a slot. Past it the slot is freed and the
    /// audit ends with no verdict.
    pub max_audit_runtime: Duration,
    /// How long a hold-mode audit may stay queued. It is the life of the
    /// pending ticket it would resolve.
    pub pending_ttl: Duration,
    /// Audits one tenant may have queued.
    pub max_queued_per_tenant: usize,
    /// Audits queued for all tenants together.
    pub max_queued: usize,
    /// Tenants tracked at once, listed ones included.
    pub max_tenants: usize,
}

impl CapacityConfig {
    /// A configuration with the specification's deadlines, the default
    /// bounds, no listed tenant and a weight of 1 for every tenant.
    #[must_use]
    pub const fn new(total_slots: u32, expected_audit: Duration) -> Self {
        Self {
            total_slots,
            tenants: BTreeMap::new(),
            unlisted_weight: 1,
            expected_audit,
            hold_deadline: DEFAULT_HOLD_DEADLINE,
            inline_deadline: DEFAULT_INLINE_DEADLINE,
            max_audit_runtime: DEFAULT_MAX_AUDIT_RUNTIME,
            pending_ttl: DEFAULT_PENDING_TICKET_TTL,
            max_queued_per_tenant: DEFAULT_MAX_QUEUED_PER_TENANT,
            max_queued: DEFAULT_MAX_QUEUED_AUDITS,
            max_tenants: DEFAULT_MAX_CAPACITY_TENANTS,
        }
    }

    fn validate(&self) -> Result<(), CapacityConfigError> {
        if self.total_slots == 0 {
            return Err(CapacityConfigError::NoSlots);
        }
        if self.unlisted_weight == 0 {
            return Err(CapacityConfigError::ZeroWeight { tenant: None });
        }
        let mut reserved = 0u64;
        for (tenant, share) in &self.tenants {
            if tenant.is_empty() || tenant.len() > MAX_CAPACITY_TENANT_BYTES {
                return Err(CapacityConfigError::TenantName);
            }
            if share.weight == 0 {
                return Err(CapacityConfigError::ZeroWeight {
                    tenant: Some(tenant.clone()),
                });
            }
            reserved = reserved.saturating_add(share.reserved.total());
        }
        // A reservation is a promise that a slot exists. More promises than
        // slots could not all be kept, so the configuration is refused.
        if reserved > u64::from(self.total_slots) {
            return Err(CapacityConfigError::ReservationsExceedSlots {
                reserved,
                total_slots: self.total_slots,
            });
        }
        for (name, value) in [
            ("expected_audit", self.expected_audit),
            ("hold_deadline", self.hold_deadline),
            ("inline_deadline", self.inline_deadline),
            ("max_audit_runtime", self.max_audit_runtime),
            ("pending_ttl", self.pending_ttl),
        ] {
            if value.is_zero() {
                return Err(CapacityConfigError::ZeroDuration(name));
            }
        }
        if self.pending_ttl < self.hold_deadline {
            return Err(CapacityConfigError::PendingTtlBelowHoldDeadline);
        }
        if self.max_tenants < self.tenants.len() {
            return Err(CapacityConfigError::TooManyTenants {
                listed: self.tenants.len(),
                max_tenants: self.max_tenants,
            });
        }
        Ok(())
    }
}

/// Why a [`CapacityConfig`] was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CapacityConfigError {
    /// `total_slots` is zero.
    #[error("the deep path needs at least one slot")]
    NoSlots,
    /// A weight is zero. `tenant` is `None` for `unlisted_weight`.
    #[error("a weight of zero would never be served (tenant {tenant:?})")]
    ZeroWeight {
        /// The tenant, or `None` for the unlisted weight.
        tenant: Option<String>,
    },
    /// A listed tenant's name is empty or longer than
    /// [`MAX_CAPACITY_TENANT_BYTES`].
    #[error("a tenant name is empty or too long")]
    TenantName,
    /// The reservations add up to more than the slots.
    #[error("{reserved} slots are reserved and only {total_slots} exist")]
    ReservationsExceedSlots {
        /// Slots reserved over all tenants and reasons.
        reserved: u64,
        /// Slots configured.
        total_slots: u32,
    },
    /// A duration is zero.
    #[error("{0} must be longer than zero")]
    ZeroDuration(&'static str),
    /// A pending audit would be dropped before its call could be told it is
    /// pending.
    #[error("pending_ttl is shorter than hold_deadline")]
    PendingTtlBelowHoldDeadline,
    /// More tenants are listed than may be tracked.
    #[error("{listed} tenants are listed and only {max_tenants} may be tracked")]
    TooManyTenants {
        /// Tenants listed.
        listed: usize,
        /// The bound.
        max_tenants: usize,
    },
}

/// The scheduler's name for one audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AuditId(u64);

impl AuditId {
    /// The id as a number, for logs.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Why an audit will not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShedCause {
    /// The tenant's queue, or the queue of all tenants, is full.
    QueueFull,
    /// The inline deadline passed before a verdict (`INS-171`).
    InlineDeadline,
    /// No more tenants can be tracked, or the tenant's name is unusable.
    TenantLimit,
    /// The scheduler has issued every audit id it has.
    IdsExhausted,
}

/// Why an audit that may not be shed could not be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefuseCause {
    /// The tenant's queue, or the queue of all tenants, is full of audits
    /// that cannot give way.
    QueueFull,
    /// No more tenants can be tracked, or the tenant's name is unusable.
    TenantLimit,
    /// The scheduler has issued every audit id it has.
    IdsExhausted,
}

/// What the caller does with the audit it just submitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "the admission says whether the audit runs, waits, is pending or will not run"]
pub enum Admission {
    /// Run the audit now and report its end with
    /// [`DeepPathCapacity::complete`].
    Run(AuditId),
    /// The audit is queued. A [`CapacityEvent::Start`] follows, or an event
    /// of [`DeepPathCapacity::expire`].
    Wait(AuditId),
    /// The audit is queued and could not finish inside the hold deadline:
    /// give the caller its pending ticket now (`INS-206`). The audit goes on.
    PendingNow(AuditId),
    /// The audit will not run. The item has had the fast path only: taint
    /// the tree (`INS-200`).
    Shed(ShedCause),
    /// The audit will not run and may not be shed. Answer the call as a
    /// deep-path outage: approval or `503`, never a pass (`INS-186`).
    Refused(RefuseCause),
}

/// Something the caller must act on for an audit other than the one it just
/// submitted, or that time brought about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityEvent {
    /// Run this queued audit now.
    Start(AuditId),
    /// Stop this running audit: its slot went back to the tenant that
    /// reserved it. The audit is queued again and keeps its deadline.
    Preempted(AuditId),
    /// This audit will not run, or its verdict is no longer waited for.
    /// Taint the tree (`INS-200`), and stop the audit if it is running.
    Shed {
        /// The audit.
        id: AuditId,
        /// Why.
        cause: ShedCause,
    },
    /// The hold deadline passed with no verdict: give the caller its pending
    /// ticket. The audit goes on.
    Pending(AuditId),
    /// A pending audit waited in the queue for the whole life of its ticket
    /// and is dropped. No verdict will come.
    Abandoned(AuditId),
    /// A running hold-mode audit held its slot past the runtime bound. Stop
    /// it. No verdict will come: answer as a deep-path outage.
    TimedOut(AuditId),
}

/// The result of [`DeepPathCapacity::submit`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "the admission and the events must both be acted on"]
pub struct Submitted {
    /// What to do with the audit submitted.
    pub admission: Admission,
    /// What the submission did to other audits.
    pub events: Vec<CapacityEvent>,
}

/// Where an audit was when it was released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditPhase {
    /// Waiting for a slot.
    Queued,
    /// Holding a slot.
    Running,
}

/// The result of [`DeepPathCapacity::complete`] or
/// [`DeepPathCapacity::cancel`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "the events name the audits to start now"]
pub struct Released {
    /// Where the audit was.
    pub phase: AuditPhase,
    /// Whether the caller had been told the audit is pending.
    pub pending: bool,
    /// The audits to start in the slot this freed.
    pub events: Vec<CapacityEvent>,
}

/// Why an audit could not be released.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CapacityError {
    /// No such audit: it ended already, was shed, timed out or never
    /// existed. A verdict for it is not waited for.
    #[error("the audit is not known to the scheduler")]
    UnknownAudit,
    /// The audit is queued, so it has no verdict to complete with.
    #[error("the audit is queued and has not run")]
    NotRunning,
}

/// Counters for one tenant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TenantAuditStats {
    /// Audits submitted, by reason.
    pub submitted: PerReason<u64>,
    /// Audits given a slot. An audit that is preempted and starts again
    /// counts each time.
    pub started: u64,
    /// Audits that ended with [`DeepPathCapacity::complete`].
    pub completed: u64,
    /// Hold-mode calls submitted.
    pub hold_calls: u64,
    /// Hold-mode calls given a pending ticket on submission (`INS-206`).
    pub pending_at_once: u64,
    /// Hold-mode calls given a pending ticket when the hold deadline passed.
    pub pending_after_deadline: u64,
    /// Audits shed, by reason. The high-impact count stays zero.
    pub shed: PerReason<u64>,
    /// Audits refused.
    pub refused: u64,
    /// Times an audit of this tenant gave its slot back.
    pub preempted: u64,
    /// Audits that held a slot past the runtime bound.
    pub timed_out: u64,
    /// Pending audits dropped from the queue at the end of their ticket's
    /// life.
    pub abandoned: u64,
}

impl TenantAuditStats {
    /// The share of hold-mode calls answered with `audit_pending`, in basis
    /// points (`INS-207`). `None` before the first hold-mode call.
    #[must_use]
    pub fn audit_pending_share_bps(&self) -> Option<u32> {
        if self.hold_calls == 0 {
            return None;
        }
        let pending = u128::from(self.pending_at_once)
            .saturating_add(u128::from(self.pending_after_deadline));
        let share = pending
            .saturating_mul(10_000)
            .checked_div(u128::from(self.hold_calls))?;
        u32::try_from(share).ok()
    }

    fn absorb(&mut self, other: &Self) {
        for reason in AuditReason::BY_PRIORITY {
            let submitted = self.submitted.get_mut(reason);
            *submitted = submitted.saturating_add(*other.submitted.get(reason));
            let shed = self.shed.get_mut(reason);
            *shed = shed.saturating_add(*other.shed.get(reason));
        }
        self.started = self.started.saturating_add(other.started);
        self.completed = self.completed.saturating_add(other.completed);
        self.hold_calls = self.hold_calls.saturating_add(other.hold_calls);
        self.pending_at_once = self.pending_at_once.saturating_add(other.pending_at_once);
        self.pending_after_deadline = self
            .pending_after_deadline
            .saturating_add(other.pending_after_deadline);
        self.refused = self.refused.saturating_add(other.refused);
        self.preempted = self.preempted.saturating_add(other.preempted);
        self.timed_out = self.timed_out.saturating_add(other.timed_out);
        self.abandoned = self.abandoned.saturating_add(other.abandoned);
    }
}

#[derive(Debug, Clone, Copy)]
struct Running {
    started_at: UnixMillis,
    order: u64,
}

#[derive(Debug)]
struct Audit {
    tenant: Arc<str>,
    reason: AuditReason,
    mode: DeepPathMode,
    submitted_at: UnixMillis,
    running: Option<Running>,
    /// The caller has been told this audit is pending.
    pending: bool,
    /// The tenant has paid for this audit's spare slot. A preempted audit is
    /// not charged again when it restarts.
    charged: bool,
}

#[derive(Debug)]
struct TenantState {
    share: TenantShare,
    listed: bool,
    in_flight: PerReason<u32>,
    /// Queued audits, highest reason first and oldest first within it.
    queue: BTreeSet<(AuditReason, AuditId)>,
    /// Running audits by reason and start order, to find the one started
    /// last when a slot is reclaimed.
    running: BTreeSet<(AuditReason, u64, AuditId)>,
    /// Virtual finish time of the tenant's last spare start.
    finish_tag: u128,
    stats: TenantAuditStats,
}

impl TenantState {
    fn new(share: TenantShare, listed: bool) -> Self {
        Self {
            share,
            listed,
            in_flight: PerReason::default(),
            queue: BTreeSet::new(),
            running: BTreeSet::new(),
            finish_tag: 0,
            stats: TenantAuditStats::default(),
        }
    }

    /// Slots this tenant holds for `reason` beyond its reservation for it.
    fn borrowed(&self, reason: AuditReason) -> u32 {
        self.in_flight
            .get(reason)
            .saturating_sub(*self.share.reserved.get(reason))
    }

    fn borrowed_total(&self) -> u64 {
        AuditReason::BY_PRIORITY
            .into_iter()
            .map(|reason| u64::from(self.borrowed(reason)))
            .fold(0, u64::saturating_add)
    }

    fn under_reservation(&self, reason: AuditReason) -> bool {
        self.in_flight.get(reason) < self.share.reserved.get(reason)
    }

    fn is_idle(&self) -> bool {
        self.queue.is_empty() && self.running.is_empty()
    }

    fn first_queued(&self, reason: AuditReason) -> Option<AuditId> {
        self.queue
            .range((reason, AuditId(0))..=(reason, AuditId(u64::MAX)))
            .next()
            .map(|&(_, id)| id)
    }

    fn last_started(&self, reason: AuditReason) -> Option<(u64, AuditId)> {
        self.running
            .range((reason, 0, AuditId(0))..=(reason, u64::MAX, AuditId(u64::MAX)))
            .next_back()
            .map(|&(_, order, id)| (order, id))
    }
}

/// The virtual-time cost of one spare start for a tenant of `weight`.
fn spare_cost(weight: u16) -> u128 {
    (1u128 << 64)
        .checked_div(u128::from(weight))
        .unwrap_or(u128::MAX)
}

/// The deep path's slots and who gets them (`INS-198..207`).
///
/// See the [module documentation](self) for what it keeps.
#[derive(Debug)]
pub struct DeepPathCapacity {
    config: CapacityConfig,
    tenants: BTreeMap<Arc<str>, TenantState>,
    audits: BTreeMap<AuditId, Audit>,
    in_flight: u32,
    queued: usize,
    next_id: u64,
    next_order: u64,
    virtual_time: u128,
    /// Counters of tenants no longer tracked, and of submissions turned away
    /// before a tenant could be tracked.
    untracked: TenantAuditStats,
}

impl DeepPathCapacity {
    /// A scheduler with every slot free.
    ///
    /// # Errors
    /// Returns a [`CapacityConfigError`] for a configuration that could not
    /// keep its promises: no slot, a zero weight, reservations beyond the
    /// slots, a zero duration, a pending life shorter than the hold deadline,
    /// or more listed tenants than may be tracked.
    pub fn new(config: CapacityConfig) -> Result<Self, CapacityConfigError> {
        config.validate()?;
        let tenants = config
            .tenants
            .iter()
            .map(|(name, share)| (Arc::from(name.as_str()), TenantState::new(*share, true)))
            .collect();
        Ok(Self {
            config,
            tenants,
            audits: BTreeMap::new(),
            in_flight: 0,
            queued: 0,
            next_id: 0,
            next_order: 0,
            virtual_time: 0,
            untracked: TenantAuditStats::default(),
        })
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &CapacityConfig {
        &self.config
    }

    /// Audits holding a slot.
    #[must_use]
    pub const fn in_flight(&self) -> u32 {
        self.in_flight
    }

    /// Audits waiting for a slot.
    #[must_use]
    pub const fn queued(&self) -> usize {
        self.queued
    }

    /// The tenant's audits in flight by reason. All zero for a tenant that
    /// is not tracked.
    #[must_use]
    pub fn tenant_in_flight(&self, tenant: &str) -> PerReason<u32> {
        self.tenants
            .get(tenant)
            .map_or_else(PerReason::default, |state| state.in_flight)
    }

    /// The tenant's queued audits by reason. All zero for a tenant that is
    /// not tracked.
    #[must_use]
    pub fn tenant_queued(&self, tenant: &str) -> PerReason<u32> {
        let mut queued = PerReason::<u32>::default();
        if let Some(state) = self.tenants.get(tenant) {
            for &(reason, _) in &state.queue {
                let count = queued.get_mut(reason);
                *count = count.saturating_add(1);
            }
        }
        queued
    }

    /// The tenant's counters, or `None` for a tenant that is not tracked.
    #[must_use]
    pub fn stats(&self, tenant: &str) -> Option<TenantAuditStats> {
        self.tenants.get(tenant).map(|state| state.stats)
    }

    /// The counters of tenants that are no longer tracked, with the
    /// submissions turned away before their tenant could be.
    #[must_use]
    pub const fn untracked_stats(&self) -> TenantAuditStats {
        self.untracked
    }

    /// Where the audit is, or `None` when the scheduler does not hold it.
    #[must_use]
    pub fn phase(&self, id: AuditId) -> Option<AuditPhase> {
        self.audits.get(&id).map(|audit| {
            if audit.running.is_some() {
                AuditPhase::Running
            } else {
                AuditPhase::Queued
            }
        })
    }

    /// Submits one audit for `tenant`.
    ///
    /// `route_mode` is the route's deadline mode. A high-impact audit is
    /// always taken in hold mode, whatever the route says (`INS-172`).
    ///
    /// The tenant name must be the authenticated tenant of the call. It is
    /// the unit of fairness, so a name the caller can choose would let one
    /// tenant claim many shares.
    pub fn submit(
        &mut self,
        now: UnixMillis,
        tenant: &str,
        reason: AuditReason,
        route_mode: DeepPathMode,
    ) -> Submitted {
        let mode = if reason.can_be_shed() {
            route_mode
        } else {
            DeepPathMode::Hold
        };
        let Some(key) = self.track(tenant) else {
            Self::count_submission(&mut self.untracked, reason, mode);
            let admission = Self::turned_away(
                &mut self.untracked,
                reason,
                ShedCause::TenantLimit,
                RefuseCause::TenantLimit,
            );
            return Submitted {
                admission,
                events: Vec::new(),
            };
        };
        if let Some(state) = self.tenants.get_mut(&key) {
            Self::count_submission(&mut state.stats, reason, mode);
        }
        let id = AuditId(self.next_id);
        let Some(next_id) = self.next_id.checked_add(1) else {
            return Submitted {
                admission: self.turn_away(
                    &key,
                    reason,
                    ShedCause::IdsExhausted,
                    RefuseCause::IdsExhausted,
                ),
                events: Vec::new(),
            };
        };

        let mut events = Vec::new();
        let under_reservation = self
            .tenants
            .get(&key)
            .is_some_and(|state| state.under_reservation(reason));
        let has_slot = if self.in_flight < self.config.total_slots {
            true
        } else {
            // A reservation is honoured now: a borrowed slot comes back.
            under_reservation && self.reclaim_one(&mut events)
        };

        if !has_slot && !self.make_room(&key, reason, &mut events) {
            return Submitted {
                admission: self.turn_away(
                    &key,
                    reason,
                    ShedCause::QueueFull,
                    RefuseCause::QueueFull,
                ),
                events,
            };
        }

        self.next_id = next_id;
        self.audits.insert(
            id,
            Audit {
                tenant: Arc::clone(&key),
                reason,
                mode,
                submitted_at: now,
                running: None,
                pending: false,
                charged: false,
            },
        );
        if has_slot {
            self.start(id, now);
            return Submitted {
                admission: Admission::Run(id),
                events,
            };
        }

        self.queued = self.queued.saturating_add(1);
        let mut pending_now = false;
        if let Some(state) = self.tenants.get_mut(&key) {
            state.queue.insert((reason, id));
            if mode == DeepPathMode::Hold
                && !Self::fits_hold_budget(&self.config, state, reason, id)
            {
                pending_now = true;
                state.stats.pending_at_once = state.stats.pending_at_once.saturating_add(1);
            }
        }
        let admission = if pending_now {
            if let Some(audit) = self.audits.get_mut(&id) {
                audit.pending = true;
            }
            Admission::PendingNow(id)
        } else {
            Admission::Wait(id)
        };
        Submitted { admission, events }
    }

    /// Reports that a running audit ended with a verdict, and frees its
    /// slot.
    ///
    /// # Errors
    /// Returns [`CapacityError::UnknownAudit`] when the scheduler no longer
    /// holds the audit (it was shed, timed out or released already), and
    /// [`CapacityError::NotRunning`] when it is queued.
    pub fn complete(&mut self, now: UnixMillis, id: AuditId) -> Result<Released, CapacityError> {
        match self.phase(id) {
            None => Err(CapacityError::UnknownAudit),
            Some(AuditPhase::Queued) => Err(CapacityError::NotRunning),
            Some(AuditPhase::Running) => {
                let (tenant, pending) = self.remove(id).ok_or(CapacityError::UnknownAudit)?;
                if let Some(state) = self.tenants.get_mut(&tenant) {
                    state.stats.completed = state.stats.completed.saturating_add(1);
                }
                let mut events = Vec::new();
                self.fill(now, &mut events);
                Ok(Released {
                    phase: AuditPhase::Running,
                    pending,
                    events,
                })
            }
        }
    }

    /// Withdraws an audit, queued or running: its call went away, or the
    /// audit failed and no verdict will come.
    ///
    /// # Errors
    /// Returns [`CapacityError::UnknownAudit`] when the scheduler no longer
    /// holds the audit.
    pub fn cancel(&mut self, now: UnixMillis, id: AuditId) -> Result<Released, CapacityError> {
        let phase = self.phase(id).ok_or(CapacityError::UnknownAudit)?;
        let (_, pending) = self.remove(id).ok_or(CapacityError::UnknownAudit)?;
        let mut events = Vec::new();
        self.fill(now, &mut events);
        Ok(Released {
            phase,
            pending,
            events,
        })
    }

    /// Applies the deadlines as of `now` and starts what the freed slots
    /// allow. Call it on a timer finer than the inline deadline.
    ///
    /// - An inline-mode audit past the inline deadline is shed, running or
    ///   not: its call has gone on with the fast path only (`INS-171`).
    /// - A hold-mode audit past the hold deadline is reported pending once
    ///   and goes on (`INS-174`).
    /// - A running hold-mode audit past the runtime bound loses its slot.
    /// - A queued hold-mode audit past the pending life is dropped.
    #[must_use = "the events say which trees to taint, which calls are pending and what to start"]
    pub fn expire(&mut self, now: UnixMillis) -> Vec<CapacityEvent> {
        enum Due {
            Shed,
            Pending,
            TimedOut,
            Abandoned,
        }
        let config = &self.config;
        let due: Vec<(AuditId, Due)> = self
            .audits
            .iter()
            .filter_map(|(&id, audit)| {
                let action = match (audit.mode, audit.running) {
                    (DeepPathMode::Inline, _) => (now
                        >= audit.submitted_at.plus(config.inline_deadline))
                    .then_some(Due::Shed),
                    (DeepPathMode::Hold, Some(running))
                        if now >= running.started_at.plus(config.max_audit_runtime) =>
                    {
                        Some(Due::TimedOut)
                    }
                    (DeepPathMode::Hold, None)
                        if now >= audit.submitted_at.plus(config.pending_ttl) =>
                    {
                        Some(Due::Abandoned)
                    }
                    (DeepPathMode::Hold, _) => (!audit.pending
                        && now >= audit.submitted_at.plus(config.hold_deadline))
                    .then_some(Due::Pending),
                };
                action.map(|action| (id, action))
            })
            .collect();

        let mut events = Vec::new();
        for (id, action) in due {
            match action {
                Due::Pending => {
                    let Some(audit) = self.audits.get_mut(&id) else {
                        continue;
                    };
                    audit.pending = true;
                    if let Some(state) = self.tenants.get_mut(&audit.tenant) {
                        state.stats.pending_after_deadline =
                            state.stats.pending_after_deadline.saturating_add(1);
                    }
                    events.push(CapacityEvent::Pending(id));
                }
                Due::Shed => {
                    let Some(reason) = self.audits.get(&id).map(|audit| audit.reason) else {
                        continue;
                    };
                    let Some((tenant, _)) = self.remove(id) else {
                        continue;
                    };
                    if let Some(state) = self.tenants.get_mut(&tenant) {
                        let shed = state.stats.shed.get_mut(reason);
                        *shed = shed.saturating_add(1);
                    }
                    events.push(CapacityEvent::Shed {
                        id,
                        cause: ShedCause::InlineDeadline,
                    });
                }
                Due::TimedOut => {
                    let Some((tenant, _)) = self.remove(id) else {
                        continue;
                    };
                    if let Some(state) = self.tenants.get_mut(&tenant) {
                        state.stats.timed_out = state.stats.timed_out.saturating_add(1);
                    }
                    events.push(CapacityEvent::TimedOut(id));
                }
                Due::Abandoned => {
                    let Some((tenant, _)) = self.remove(id) else {
                        continue;
                    };
                    if let Some(state) = self.tenants.get_mut(&tenant) {
                        state.stats.abandoned = state.stats.abandoned.saturating_add(1);
                    }
                    events.push(CapacityEvent::Abandoned(id));
                }
            }
        }
        self.fill(now, &mut events);
        events
    }

    fn count_submission(stats: &mut TenantAuditStats, reason: AuditReason, mode: DeepPathMode) {
        let submitted = stats.submitted.get_mut(reason);
        *submitted = submitted.saturating_add(1);
        if mode == DeepPathMode::Hold {
            stats.hold_calls = stats.hold_calls.saturating_add(1);
        }
    }

    /// The admission of an audit that is not taken, counted on `stats`. A
    /// reason that may not be shed is refused, whatever the cause.
    fn turned_away(
        stats: &mut TenantAuditStats,
        reason: AuditReason,
        shed: ShedCause,
        refuse: RefuseCause,
    ) -> Admission {
        if reason.can_be_shed() {
            let count = stats.shed.get_mut(reason);
            *count = count.saturating_add(1);
            Admission::Shed(shed)
        } else {
            stats.refused = stats.refused.saturating_add(1);
            Admission::Refused(refuse)
        }
    }

    fn turn_away(
        &mut self,
        tenant: &Arc<str>,
        reason: AuditReason,
        shed: ShedCause,
        refuse: RefuseCause,
    ) -> Admission {
        let stats = self
            .tenants
            .get_mut(tenant)
            .map_or(&mut self.untracked, |state| &mut state.stats);
        Self::turned_away(stats, reason, shed, refuse)
    }

    /// The key of the tenant's state, creating it when there is room.
    ///
    /// When the table is full, an idle unlisted tenant makes way: the one
    /// whose spare service lies furthest back. Its counters are kept in
    /// `untracked`.
    fn track(&mut self, tenant: &str) -> Option<Arc<str>> {
        if let Some((key, _)) = self.tenants.get_key_value(tenant) {
            return Some(Arc::clone(key));
        }
        if tenant.is_empty() || tenant.len() > MAX_CAPACITY_TENANT_BYTES {
            return None;
        }
        if self.tenants.len() >= self.config.max_tenants {
            let evict = self
                .tenants
                .iter()
                .filter(|(_, state)| !state.listed && state.is_idle())
                .min_by_key(|(_, state)| state.finish_tag)
                .map(|(key, _)| Arc::clone(key))?;
            if let Some(state) = self.tenants.remove(&evict) {
                self.untracked.absorb(&state.stats);
            }
        }
        let key: Arc<str> = Arc::from(tenant);
        let share = TenantShare {
            reserved: PerReason::default(),
            weight: self.config.unlisted_weight,
        };
        self.tenants
            .insert(Arc::clone(&key), TenantState::new(share, false));
        Some(key)
    }

    /// Whether a hold-mode audit just queued for the tenant is expected to
    /// finish inside the hold deadline (`INS-206`, reading of `INS-Q4` in
    /// the module documentation).
    fn fits_hold_budget(
        config: &CapacityConfig,
        state: &TenantState,
        reason: AuditReason,
        id: AuditId,
    ) -> bool {
        let ahead_and_self = state.queue.range(..=(reason, id)).count();
        let guaranteed =
            usize::try_from((*state.share.reserved.get(reason)).max(1)).unwrap_or(usize::MAX);
        let rounds = ahead_and_self.div_ceil(guaranteed).saturating_add(1);
        u32::try_from(rounds)
            .ok()
            .and_then(|rounds| config.expected_audit.checked_mul(rounds))
            .is_some_and(|estimate| estimate <= config.hold_deadline)
    }

    /// Makes sure the tenant may queue one more audit for `reason`.
    ///
    /// When a queue bound is reached, the tenant's own newest audit of the
    /// lowest reason makes way, if that reason is lower than the new audit's
    /// and its caller has not been promised a verdict. Nothing else is
    /// displaced: another tenant's queue is not this tenant's to spend.
    fn make_room(
        &mut self,
        tenant: &Arc<str>,
        reason: AuditReason,
        events: &mut Vec<CapacityEvent>,
    ) -> bool {
        let Some(state) = self.tenants.get(tenant) else {
            return false;
        };
        if state.queue.len() < self.config.max_queued_per_tenant
            && self.queued < self.config.max_queued
        {
            return true;
        }
        let audits = &self.audits;
        let victim = state
            .queue
            .iter()
            .rev()
            .find(|(_, id)| audits.get(id).is_some_and(|audit| !audit.pending))
            .copied();
        let Some((victim_reason, victim)) = victim else {
            return false;
        };
        if victim_reason <= reason || !victim_reason.can_be_shed() {
            return false;
        }
        if self.remove(victim).is_none() {
            return false;
        }
        if let Some(state) = self.tenants.get_mut(tenant) {
            let shed = state.stats.shed.get_mut(victim_reason);
            *shed = shed.saturating_add(1);
        }
        events.push(CapacityEvent::Shed {
            id: victim,
            cause: ShedCause::QueueFull,
        });
        true
    }

    /// Takes back one borrowed slot and queues its audit again. Returns
    /// whether a slot was freed.
    ///
    /// The slot comes from the lowest reason that has a borrower. Among the
    /// tenants borrowing for that reason it comes from the one holding the
    /// most borrowed slots for its weight, and there from the audit started
    /// last, which has the least work to lose.
    fn reclaim_one(&mut self, events: &mut Vec<CapacityEvent>) -> bool {
        let mut victim: Option<(Arc<str>, AuditId)> = None;
        for reason in AuditReason::BY_PRIORITY.into_iter().rev() {
            let mut heaviest: Option<(u64, u16, &Arc<str>, AuditId)> = None;
            for (key, state) in &self.tenants {
                if state.borrowed(reason) == 0 {
                    continue;
                }
                let Some((_, id)) = state.last_started(reason) else {
                    continue;
                };
                let borrowed = state.borrowed_total();
                let weight = state.share.weight;
                // `borrowed / weight` compared without dividing.
                let heavier = heaviest.is_none_or(|(other, other_weight, _, _)| {
                    u128::from(borrowed).saturating_mul(u128::from(other_weight))
                        > u128::from(other).saturating_mul(u128::from(weight))
                });
                if heavier {
                    heaviest = Some((borrowed, weight, key, id));
                }
            }
            if let Some((_, _, key, id)) = heaviest {
                victim = Some((Arc::clone(key), id));
                break;
            }
        }
        let Some((tenant, id)) = victim else {
            return false;
        };
        let Some(audit) = self.audits.get_mut(&id) else {
            return false;
        };
        let Some(running) = audit.running.take() else {
            return false;
        };
        let reason = audit.reason;
        let Some(state) = self.tenants.get_mut(&tenant) else {
            return false;
        };
        state.running.remove(&(reason, running.order, id));
        let in_flight = state.in_flight.get_mut(reason);
        *in_flight = in_flight.saturating_sub(1);
        state.queue.insert((reason, id));
        state.stats.preempted = state.stats.preempted.saturating_add(1);
        self.in_flight = self.in_flight.saturating_sub(1);
        self.queued = self.queued.saturating_add(1);
        events.push(CapacityEvent::Preempted(id));
        true
    }

    /// Gives a slot to an audit the scheduler holds. The caller has checked
    /// that a slot is free.
    fn start(&mut self, id: AuditId, now: UnixMillis) {
        let Some(audit) = self.audits.get_mut(&id) else {
            return;
        };
        let Some(state) = self.tenants.get_mut(&audit.tenant) else {
            return;
        };
        // A start inside the reservation is the tenant's own slot. Any other
        // start is spare capacity, and the tenant's turn moves back by its
        // weight.
        if !state.under_reservation(audit.reason) && !audit.charged {
            let start_tag = self.virtual_time.max(state.finish_tag);
            state.finish_tag = start_tag.saturating_add(spare_cost(state.share.weight));
            self.virtual_time = start_tag;
            audit.charged = true;
        }
        let order = self.next_order;
        self.next_order = self.next_order.saturating_add(1);
        audit.running = Some(Running {
            started_at: now,
            order,
        });
        state.running.insert((audit.reason, order, id));
        let in_flight = state.in_flight.get_mut(audit.reason);
        *in_flight = in_flight.saturating_add(1);
        state.stats.started = state.stats.started.saturating_add(1);
        self.in_flight = self.in_flight.saturating_add(1);
    }

    /// Forgets an audit, queued or running, and gives back what it held.
    /// Returns its tenant and whether its caller had been told it is
    /// pending.
    fn remove(&mut self, id: AuditId) -> Option<(Arc<str>, bool)> {
        let audit = self.audits.remove(&id)?;
        if let Some(state) = self.tenants.get_mut(&audit.tenant) {
            if let Some(running) = audit.running {
                state.running.remove(&(audit.reason, running.order, id));
                let in_flight = state.in_flight.get_mut(audit.reason);
                *in_flight = in_flight.saturating_sub(1);
            } else {
                state.queue.remove(&(audit.reason, id));
            }
        }
        if audit.running.is_some() {
            self.in_flight = self.in_flight.saturating_sub(1);
        } else {
            self.queued = self.queued.saturating_sub(1);
        }
        Some((audit.tenant, audit.pending))
    }

    /// Starts queued audits while a slot is free.
    fn fill(&mut self, now: UnixMillis, events: &mut Vec<CapacityEvent>) {
        while self.in_flight < self.config.total_slots {
            let Some(id) = self.next_to_start() else {
                break;
            };
            let Some(audit) = self.audits.get(&id) else {
                break;
            };
            let (tenant, reason) = (Arc::clone(&audit.tenant), audit.reason);
            if let Some(state) = self.tenants.get_mut(&tenant) {
                state.queue.remove(&(reason, id));
            }
            self.queued = self.queued.saturating_sub(1);
            self.start(id, now);
            events.push(CapacityEvent::Start(id));
        }
    }

    /// The queued audit a free slot goes to.
    ///
    /// An audit inside its tenant's reservation comes first: highest reason,
    /// then oldest. Otherwise the slot is spare and goes to the tenant whose
    /// turn is earliest in virtual time, and to that tenant's first audit.
    fn next_to_start(&self) -> Option<AuditId> {
        let reserved = self
            .tenants
            .values()
            .flat_map(|state| {
                AuditReason::BY_PRIORITY.into_iter().filter_map(|reason| {
                    state
                        .under_reservation(reason)
                        .then(|| state.first_queued(reason))
                        .flatten()
                        .map(|id| (reason, id))
                })
            })
            .min();
        if let Some((_, id)) = reserved {
            return Some(id);
        }
        self.tenants
            .values()
            .filter_map(|state| {
                let &(reason, id) = state.queue.first()?;
                Some((self.virtual_time.max(state.finish_tag), reason, id))
            })
            .min()
            .map(|(_, _, id)| id)
    }
}
