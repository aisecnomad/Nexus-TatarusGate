//! The gate a restored cluster serves through: closed until the restore is
//! shown complete, and open only for what was rebuilt.
//!
//! The specification's rule is that a cluster restored from a backup serves no
//! high-impact call and no new delegation until the running totals are
//! rebuilt from receipts and every revocation recorded after the backup is
//! applied (`DEP-081`, `REV-147`, `REV-148`). The gate is that rule as a
//! type. It starts closed. It opens when [`RestoreGate::open`] has read a
//! [`Plan`] made from verified records and a second reading of the store that
//! holds everything the plan requires, and it opens for the limits the plan
//! makes whole and no others.
//!
//! # What a refusal is
//!
//! Both refusals are an outage, answered with 503 and a retry hint, the way
//! [`tatarus_token::TotalsRead::NotServing`] is. Neither is a decision about
//! the call: the rules never saw it. A caller that turned one into a denial
//! would teach clients that a call the cluster could not yet judge was judged.
//!
//! # What the gate does not hold
//!
//! The gate is in memory. A process that restarts has lost it and starts at
//! [`RestoreGate::begin`], which is closed. Whether a restart after opening
//! should stay open is the caller's to persist, together with the plan it
//! opened on.

use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_core::UnixMillis;
use tatarus_token::LimitId;

use crate::plan::{Finding, MAX_REPORTED, Plan, RestoredStore, Unapplied};

/// How long a plan is good for after the time it was made as of.
///
/// While the gate is closed nothing high-impact is served, so nothing is
/// spent after the totals were rebuilt. The longer the gap, the more a second
/// writer could have recorded that the plan does not show.
pub const MAX_PLAN_AGE: Duration = Duration::from_secs(10 * 60);

/// What a call is, for the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallClass<'a> {
    /// A high-impact call, with the cumulative limits it is under: the
    /// Registry's limit on the tool, and any limit a policy rule sets. A call
    /// under none passes an empty list.
    HighImpact {
        /// The limits.
        limits: &'a [LimitId],
    },
    /// The start of a new delegation tree.
    NewDelegation,
    /// Anything else.
    Other,
}

/// Why the gate did not serve a call. Both are outages.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The restore is not complete.
    #[error("the store is being restored")]
    Restoring,
    /// The running total of a limit under the call was not rebuilt, or the
    /// restore does not know the limit.
    #[error("a running total under the call was not rebuilt")]
    TotalNotRebuilt(LimitId),
}

/// Why [`RestoreGate::open`] did not open the gate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpenRefusal {
    /// The plan is for another restore.
    #[error("the plan is for another restore")]
    PlanForAnotherRestore,
    /// The plan was made as of a time after now.
    #[error("the plan is from the future")]
    PlanFromTheFuture,
    /// The plan was made more than [`MAX_PLAN_AGE`] ago.
    #[error("the plan is too old")]
    PlanTooOld,
    /// The gate is open and the plan is not newer than the one it opened on.
    #[error("the plan is not newer than the one the gate opened on")]
    PlanNotNewer,
    /// The plan has findings that stop the restore.
    #[error("the plan has findings that stop the restore")]
    Blocked {
        /// The findings, at most [`MAX_REPORTED`].
        blockers: Vec<Finding>,
        /// Whether there were more.
        more: bool,
    },
    /// The store does not yet hold what the plan requires.
    #[error("the store does not hold what the plan requires")]
    NotApplied(Unapplied),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Reconciling,
    Open {
        opened_at: UnixMillis,
        plan_as_of: UnixMillis,
        served: BTreeSet<LimitId>,
    },
}

/// The gate of one restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreGate {
    restored_at: UnixMillis,
    state: State,
}

impl RestoreGate {
    /// The gate of a restored store brought up at `restored_at`, closed.
    #[must_use]
    pub const fn begin(restored_at: UnixMillis) -> Self {
        Self {
            restored_at,
            state: State::Reconciling,
        }
    }

    /// When the restored store was brought up.
    #[must_use]
    pub const fn restored_at(&self) -> UnixMillis {
        self.restored_at
    }

    /// Opens the gate for the limits `plan` makes whole, when `plan` is the
    /// plan of this restore, is no older than [`MAX_PLAN_AGE`] at `now`, has
    /// no finding that stops the restore, and `after`, a reading of the store
    /// taken after the plan was applied, holds everything the plan requires.
    ///
    /// Called again on an open gate with a newer plan, it replaces the set of
    /// limits served. That is how a limit that was held is served once what
    /// held it is fixed, and how one the newer records show held is stopped.
    /// The gate stays open for the trees it opened for.
    ///
    /// # Errors
    /// [`OpenRefusal`]. The gate is unchanged.
    pub fn open(
        &mut self,
        plan: &Plan,
        after: &RestoredStore,
        now: UnixMillis,
    ) -> Result<(), OpenRefusal> {
        if plan.restored_at() != self.restored_at {
            return Err(OpenRefusal::PlanForAnotherRestore);
        }
        if now < plan.as_of() {
            return Err(OpenRefusal::PlanFromTheFuture);
        }
        if now.since(plan.as_of()) > MAX_PLAN_AGE {
            return Err(OpenRefusal::PlanTooOld);
        }
        if let State::Open { plan_as_of, .. } = &self.state
            && plan.as_of() <= *plan_as_of
        {
            return Err(OpenRefusal::PlanNotNewer);
        }
        let mut blockers: Vec<Finding> = plan.blockers().cloned().collect();
        if !blockers.is_empty() {
            let more = blockers.len() > MAX_REPORTED;
            blockers.truncate(MAX_REPORTED);
            return Err(OpenRefusal::Blocked { blockers, more });
        }
        let unapplied = plan.unapplied(after);
        if !unapplied.is_empty() {
            return Err(OpenRefusal::NotApplied(unapplied));
        }
        let opened_at = match &self.state {
            State::Reconciling => now,
            State::Open { opened_at, .. } => *opened_at,
        };
        self.state = State::Open {
            opened_at,
            plan_as_of: plan.as_of(),
            served: plan.served().clone(),
        };
        Ok(())
    }

    /// Whether the gate is open.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        matches!(self.state, State::Open { .. })
    }

    /// When the gate first opened, if it has.
    #[must_use]
    pub const fn opened_at(&self) -> Option<UnixMillis> {
        match &self.state {
            State::Reconciling => None,
            State::Open { opened_at, .. } => Some(*opened_at),
        }
    }

    /// Whether the gate serves `call`.
    ///
    /// # Errors
    /// [`Refusal::Restoring`] for a high-impact call or a new delegation while
    /// the gate is closed. [`Refusal::TotalNotRebuilt`] for a high-impact
    /// call under a limit the restore did not make whole, once it is open.
    pub fn admit(&self, call: CallClass<'_>) -> Result<(), Refusal> {
        match (&self.state, call) {
            (_, CallClass::Other) => Ok(()),
            (State::Reconciling, CallClass::HighImpact { .. } | CallClass::NewDelegation) => {
                Err(Refusal::Restoring)
            }
            (State::Open { .. }, CallClass::NewDelegation) => Ok(()),
            (State::Open { served, .. }, CallClass::HighImpact { limits }) => {
                match limits.iter().find(|limit| !served.contains(*limit)) {
                    None => Ok(()),
                    Some(limit) => Err(Refusal::TotalNotRebuilt(limit.clone())),
                }
            }
        }
    }

    /// Whether the running totals of `limit` are served.
    #[must_use]
    pub fn serves_totals(&self, limit: &LimitId) -> bool {
        match &self.state {
            State::Reconciling => false,
            State::Open { served, .. } => served.contains(limit),
        }
    }

    /// Whether a delegation tree created at `created_at` may go on at `now`.
    ///
    /// Only a tree created after the gate opened may. A tree the restored
    /// store holds from before is as old as the backup: its taint watermark
    /// and the calls charged to it can be behind what happened, and a ticket
    /// that was void may be live again. The specification ends the trees and
    /// pending tickets of a lost cluster with it, and a restored cluster does
    /// the same.
    #[must_use]
    pub fn may_continue_tree(&self, created_at: UnixMillis, now: UnixMillis) -> bool {
        self.created_after_opening(created_at, now)
    }

    /// Whether an approval ticket created at `created_at` may be redeemed at
    /// `now`. As for a tree.
    #[must_use]
    pub fn may_redeem_ticket(&self, created_at: UnixMillis, now: UnixMillis) -> bool {
        self.created_after_opening(created_at, now)
    }

    fn created_after_opening(&self, created_at: UnixMillis, now: UnixMillis) -> bool {
        match &self.state {
            State::Reconciling => false,
            State::Open { opened_at, .. } => *opened_at <= created_at && created_at <= now,
        }
    }
}
