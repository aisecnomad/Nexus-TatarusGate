//! Couple the bounded inspection scheduler to the authenticated tree.
//! An aligned verdict is only eligibility for a fresh authorization check.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tatarus_core::{Clock, Sha256Digest, TaintView, TicketId, UnixMillis};
use tatarus_inspection::admission::{Admission, Assignment, AuditQueue, Capacity, Pool};
use tatarus_inspection::{
    DeepPathOutcome, InspectionAction, PendingAuditTicket, RetryPolicyCheck, RouteInspectionConfig,
    RoutingInput, TicketRedemption,
};

use super::{Authority, Exposure, Scope, Snapshot, Unavailable};

struct Binding {
    scope: Scope,
    minimum: AtomicI64,
    digest: Sha256Digest,
    expiry: UnixMillis,
    floor: TaintView,
    claimed: AtomicBool,
}

struct Queue {
    audits: AuditQueue,
    // At most one binding per bounded, retained queue entry. Never copy request bytes.
    bindings: BTreeMap<TicketId, Arc<Binding>>,
    ready: BTreeMap<TicketId, Arc<Binding>>,
}

/// A single shard. Keep this object in the trusted service. A restart
/// invalidates all outstanding work. Submit a new request after fresh checks.
pub struct LiveAudits<'a> {
    primary: &'a Authority,
    queue: Mutex<Queue>,
}

impl<'a> LiveAudits<'a> {
    /// Build a shard with the configured tenant and reason reservations.
    ///
    /// # Errors
    /// Rejects an invalid or unbounded capacity plan.
    pub fn new(
        primary: &'a Authority,
        capacity: BTreeMap<Pool, Capacity>,
    ) -> Result<Self, Unavailable> {
        Ok(Self {
            primary,
            queue: Mutex::new(Queue {
                audits: AuditQueue::new(capacity).map_err(|_| Unavailable)?,
                bindings: BTreeMap::new(),
                ready: BTreeMap::new(),
            }),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Queue>, Unavailable> {
        self.queue.lock().map_err(|_| Unavailable)
    }

    /// Route using the worse of the verified request floor and current tree.
    /// Persist inline shedding taint before returning control to the caller.
    ///
    /// # Errors
    /// Rejects an unresolved read, incorrect tree, expired ticket or failed commit.
    pub async fn submit(
        &self,
        clock: &dyn Clock,
        scope: &Scope,
        config: &RouteInspectionConfig,
        input: &RoutingInput,
        ticket: PendingAuditTicket,
    ) -> Result<Admission, Unavailable> {
        if ticket.txn() != &scope.tree {
            return Err(Unavailable);
        }
        let state = self.primary.sink_snapshot(scope).await?;
        let mut input = input.clone();
        input.tree_taint = input.tree_taint.combine(state.view());
        let id = ticket.ticket_id().clone();
        let binding = Arc::new(Binding {
            minimum: AtomicI64::new(state.scope.minimum),
            scope: state.scope,
            floor: input.tree_taint,
            claimed: AtomicBool::new(false),
            expiry: ticket.expires_at(),
            digest: ticket.request_digest(),
        });
        let admission = {
            let mut queue = self.lock()?;
            let now = clock.now();
            queue.bindings.retain(|_, b| b.expiry > now);
            queue.ready.retain(|_, b| b.expiry > now);
            let result = queue
                .audits
                .submit(clock, &scope.tenant, config, &input, ticket)
                .map_err(|_| Unavailable)?;
            if matches!(result, Admission::Wait(..) | Admission::Pending) {
                queue.bindings.insert(id, binding.clone());
            }
            result
        };
        if let Admission::Shed(outcome) = &admission {
            self.commit(&binding, outcome).await?;
        }
        Ok(admission)
    }

    /// Claim a job from the selected worker pool.
    ///
    /// # Errors
    /// Returns unavailable on clock rollback or an inconsistent shard.
    pub fn take(&self, clock: &dyn Clock, pool: Pool) -> Result<Option<Assignment>, Unavailable> {
        self.lock()?
            .audits
            .take(clock, pool)
            .map_err(|_| Unavailable)
    }

    async fn commit(
        &self,
        binding: &Binding,
        outcome: &DeepPathOutcome,
    ) -> Result<(), Unavailable> {
        if outcome.taint_delta.is_tainted() {
            self.primary
                .raise(
                    &binding.scope,
                    &Exposure {
                        flags: outcome.taint_delta,
                        ..Exposure::default()
                    },
                )
                .await?;
        }
        Ok(())
    }

    /// Parse the worker response restrictively and persist any taint on
    /// the original tree. A pass never releases stored request bytes here.
    ///
    /// # Errors
    /// Rejects stale assignments and uncertain taint updates.
    pub async fn finish(
        &self,
        clock: &dyn Clock,
        job: Assignment,
        response: &str,
    ) -> Result<DeepPathOutcome, Unavailable> {
        let (binding, outcome) = {
            let mut queue = self.lock()?;
            let (tenant, id, digest) = job.binding();
            let binding = queue.bindings.get(id).ok_or(Unavailable)?;
            if tenant != &binding.scope.tenant || digest != binding.digest {
                return Err(Unavailable);
            }
            let id = id.clone();
            let outcome = queue
                .audits
                .finish(clock, job, response)
                .map_err(|_| Unavailable)?;
            let binding = queue.bindings.remove(&id).ok_or(Unavailable)?;
            if outcome.action == InspectionAction::Pass {
                queue.ready.insert(id, binding.clone());
            }
            (binding, outcome)
        };
        self.commit(&binding, &outcome).await?;
        Ok(outcome)
    }

    /// Reauthorize the original digest against the live tree, token,
    /// revocation, task, relationship and route policy. The trusted callback
    /// must be side-effect free and check all current labels. No retry payload is accepted. Returned
    /// bytes still go through the normal mint and dispatch gates.
    ///
    /// # Errors
    /// Wrong scope, replay, rollback, expiry or uncertain authority withhold bytes.
    pub async fn redeem(
        &self,
        clock: &dyn Clock,
        scope: &Scope,
        id: &TicketId,
        authorize: impl FnOnce(&Snapshot, Sha256Digest) -> RetryPolicyCheck,
    ) -> Result<TicketRedemption, Unavailable> {
        let binding = self.lock()?.ready.get(id).cloned().ok_or(Unavailable)?;
        if scope.tree != binding.scope.tree
            || scope.tenant != binding.scope.tenant
            || clock.now() >= binding.expiry
        {
            return Err(Unavailable);
        }
        let mut state = self
            .primary
            .sink_snapshot_tracked(scope, &binding.minimum)
            .await?;
        // Only one current caller may run the synchronous policy check. A
        // failed or interrupted check burns this attempt until expiry.
        if clock.now() >= binding.expiry || binding.claimed.swap(true, Ordering::AcqRel) {
            return Err(Unavailable);
        }
        let decision = match binding.floor {
            TaintView::Known(flags) => {
                state.exposure.flags = state.exposure.flags.join(flags);
                authorize(&state, binding.digest)
            }
            TaintView::Assumed | TaintView::Unknown => RetryPolicyCheck::Deny,
        };
        let mut queue = self.lock()?;
        // No database wait or policy callback holds the scheduler mutex.
        // A concurrent redemption or expiry and ID reuse invalidates this check.
        if !queue
            .ready
            .get(id)
            .is_some_and(|current| Arc::ptr_eq(current, &binding))
        {
            return Err(Unavailable);
        }
        queue.ready.remove(id);
        queue
            .audits
            .redeem(clock, &scope.tenant, id, &scope.tree, decision)
            .map_err(|_| Unavailable)
    }
}
