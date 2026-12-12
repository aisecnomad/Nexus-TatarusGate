//! Bounded admission for independent deep-path worker pools (INS-198..207).
//! Only the authenticated router assigns a tenant and risk. Workers take a
//! private assignment, not a caller-supplied ticket id. No model verdict can
//! grant an action. Hold retries still pass gate 2 and gate 5.

use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{Clock, Namespace, Sha256Digest, TicketId, Txn, UnixMillis};

use crate::{
    AuditorResponse, DEFAULT_MAX_PENDING_TICKETS, DEFAULT_PENDING_TICKET_TTL, DeepPathMode,
    DeepPathOutcome, EscalationTrigger, PendingAuditTicket, PendingAuditTicketStore,
    PendingTicketState, RetryPolicyCheck, RouteInspectionConfig, RoutingDecision, RoutingInput,
    TicketRedemption, apply_audit_verdict, handle_inline_timeout_or_shed, route_inspection,
};

/// Independent worker capacity prevents low-priority saturation from
/// consuming a high-impact slot. Within each pool idle shares are lent.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Pool {
    /// High-impact calls always hold.
    HighImpact,
    /// Unknown or tainted tree.
    Tainted,
    /// Uncertain scores and other requested audits.
    Other,
}

/// Runtime configuration per reason. The service estimate includes inference,
/// serialization and transport. Use a conservative measured upper percentile.
pub struct Capacity {
    /// Worker count reserved exclusively for this reason.
    pub workers: NonZeroU16,
    /// Estimated end-to-end service time of one job.
    pub service_time: Duration,
    /// Tenant reservations and weights.
    pub tenants: BTreeMap<Namespace, Share>,
}

/// An explicit tenant assignment. There is no anonymous fallback.
pub struct Share {
    /// Guaranteed concurrent calls when the tenant has work ready.
    pub reserved: NonZeroU16,
    /// Relative weight for surplus worker time.
    pub weight: NonZeroU16,
    /// Maximum outstanding work for this tenant and reason.
    pub limit: NonZeroU16,
}

/// Failure to establish authority, capacity or ticket integrity blocks dispatch.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("audit admission unavailable")]
pub struct Unavailable;

/// What the enforcement point must do while waiting.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Admission {
    /// Only the existing fast-path and policy decisions apply.
    FastPath,
    /// Wait until this deadline. A hold timeout returns audit_pending.
    Wait(DeepPathMode, UnixMillis),
    /// Return audit_pending immediately. The stored bytes remain blocked.
    Pending,
    /// Commit the returned taint before proceeding under the remaining gates.
    Shed(DeepPathOutcome),
}

struct Entry {
    id: TicketId,
    digest: Sha256Digest,
    expiry: UnixMillis,
    deadline: UnixMillis,
    mode: DeepPathMode,
    generation: u64,
}

struct Lane {
    share: Share,
    queued: VecDeque<Entry>,
    running: usize,
    last_reserved: u128,
    finish: u128,
}

struct Workers {
    lanes: BTreeMap<Namespace, Lane>,
    capacity: usize,
    service: Duration,
    turn: u128,
    virtual_time: u128,
}

struct Retained {
    tenant: Namespace,
    pool: Pool,
    expiry: UnixMillis,
    inline_deadline: Option<UnixMillis>,
    bytes: usize,
}

/// Private correlation between the worker, tenant and exact stored bytes.
/// Lost assignments expire without dispatch. Never derive one from model JSON.
#[must_use]
pub struct Assignment {
    owner: Arc<()>,
    tenant: Namespace,
    pool: Pool,
    entry: Entry,
}

impl Assignment {
    /// Select the pre-built, bounded auditor view by these three values.
    #[must_use]
    pub fn binding(&self) -> (&Namespace, &TicketId, Sha256Digest) {
        (&self.tenant, &self.entry.id, self.entry.digest)
    }
}

/// One scheduler and ticket store per deployment shard. Serialize access.
/// Only identifiers, timestamps and counters are copied into the queue.
pub struct AuditQueue {
    owner: Arc<()>,
    retained: BTreeMap<TicketId, Retained>,
    lanes: usize,
    pools: BTreeMap<Pool, Workers>,
    tickets: PendingAuditTicketStore,
    active: BTreeMap<u64, (Pool, Namespace, UnixMillis)>,
    generation: u64,
    last: UnixMillis,
}

impl AuditQueue {
    /// Configure all reason pools and finite tenant limits.
    ///
    /// # Errors
    /// Rejects missing capacity, unachievable reservations or excess queue size.
    pub fn new(config: BTreeMap<Pool, Capacity>) -> Result<Self, Unavailable> {
        if config.len() != 3 {
            return Err(Unavailable);
        }
        let mut pools = BTreeMap::new();
        let mut total = 0usize;
        for (pool, cap) in config {
            if cap.tenants.is_empty() || cap.service_time.is_zero() {
                return Err(Unavailable);
            }
            let capacity = usize::from(cap.workers.get());
            let mut reserved = 0usize;
            let mut lanes = BTreeMap::new();
            for (tenant, share) in cap.tenants {
                reserved = reserved.saturating_add(usize::from(share.reserved.get()));
                total = total.saturating_add(usize::from(share.limit.get()));
                if reserved > capacity
                    || share.limit < share.reserved
                    || total > DEFAULT_MAX_PENDING_TICKETS
                {
                    return Err(Unavailable);
                }
                lanes.insert(
                    tenant,
                    Lane {
                        share,
                        queued: VecDeque::new(),
                        running: 0,
                        last_reserved: 0,
                        finish: 0,
                    },
                );
            }
            pools.insert(
                pool,
                Workers {
                    lanes,
                    capacity,
                    service: cap.service_time,
                    turn: 0,
                    virtual_time: 0,
                },
            );
        }
        let lanes = pools.values().map(|w| w.lanes.len()).sum();
        Ok(Self {
            owner: Arc::new(()),
            retained: BTreeMap::new(),
            lanes,
            pools,
            tickets: PendingAuditTicketStore::new(DEFAULT_MAX_PENDING_TICKETS),
            generation: 0,
            last: UnixMillis::EPOCH,
            active: BTreeMap::new(),
        })
    }

    fn advance(&mut self, clock: &dyn Clock) -> Result<UnixMillis, Unavailable> {
        let now = clock.now();
        if now < self.last {
            return Err(Unavailable);
        }
        self.last = now;
        self.retained.retain(|_, item| now < item.expiry);
        for workers in self.pools.values_mut() {
            for lane in workers.lanes.values_mut() {
                lane.queued.retain(|e| now < e.expiry);
                lane.running = 0;
            }
        }
        self.active.retain(|_, (_, _, end)| now < *end);
        for (pool, tenant, _) in self.active.values() {
            let lane = self
                .pools
                .get_mut(pool)
                .and_then(|w| w.lanes.get_mut(tenant))
                .ok_or(Unavailable)?;
            lane.running = lane.running.saturating_add(1);
        }
        Ok(now)
    }

    /// Derive the pool from the real risk router. The trusted caller provides
    /// a unique ticket and canonical request, never a client-selected lane.
    ///
    /// # Errors
    /// Unconfigured tenants, exhausted hold capacity, bad tickets and clock
    /// rollback block. A pending result exists only after ticket storage.
    pub fn submit(
        &mut self,
        clock: &dyn Clock,
        tenant: &Namespace,
        config: &RouteInspectionConfig,
        input: &RoutingInput,
        ticket: PendingAuditTicket,
    ) -> Result<Admission, Unavailable> {
        let now = self.advance(clock)?;
        let RoutingDecision::EscalateToDeepPath { triggers, mode } =
            route_inspection(config, input)
        else {
            return Ok(Admission::FastPath);
        };
        let pool = if triggers.contains(&EscalationTrigger::HighImpactAction) {
            Pool::HighImpact
        } else if triggers.contains(&EscalationTrigger::TaintedTree) {
            Pool::Tainted
        } else {
            Pool::Other
        };
        let workers = self.pools.get_mut(&pool).ok_or(Unavailable)?;
        let lane = workers.lanes.get_mut(tenant).ok_or(Unavailable)?;
        let outstanding = lane.running.saturating_add(lane.queued.len());
        if ticket.state() != PendingTicketState::AuditPending
            || self.retained.contains_key(ticket.ticket_id())
            || ticket.created_at() > now
            || ticket.expires_at() <= now
            || ticket.expires_at().since(ticket.created_at()) > DEFAULT_PENDING_TICKET_TTL
        {
            return Err(Unavailable);
        }
        let deadline = ticket.created_at().plus(match mode {
            DeepPathMode::Inline => config.inline_deadline,
            DeepPathMode::Hold => config.hold_deadline,
        });
        let waves = outstanding
            .saturating_add(1)
            .div_ceil(usize::from(lane.share.reserved.get()));
        let projected = now.plus(
            workers
                .service
                .saturating_mul(u32::try_from(waves).map_err(|_| Unavailable)?),
        );
        // Include terminal tickets so a burst in one lane cannot consume
        // another tenant's ticket slots or byte budget via tombstones.
        let (count, bytes) = self
            .retained
            .values()
            .filter(|item| &item.tenant == tenant && item.pool == pool)
            .fold((0usize, 0usize), |(n, total), item| {
                (n.saturating_add(1), total.saturating_add(item.bytes))
            });
        let full = outstanding >= usize::from(lane.share.limit.get())
            || count
                >= DEFAULT_MAX_PENDING_TICKETS
                    .checked_div(self.lanes)
                    .ok_or(Unavailable)?
            || bytes.saturating_add(ticket.retained_request_bytes())
                > crate::router::DEFAULT_MAX_PENDING_TICKET_BYTES
                    .checked_div(self.lanes)
                    .ok_or(Unavailable)?;
        if mode == DeepPathMode::Inline && (full || projected >= deadline) {
            return Ok(Admission::Shed(handle_inline_timeout_or_shed()));
        }
        if full || projected >= ticket.expires_at() {
            return Err(Unavailable);
        }
        self.generation = self.generation.checked_add(1).ok_or(Unavailable)?;
        let entry = Entry {
            id: ticket.ticket_id().clone(),
            digest: ticket.request_digest(),
            expiry: ticket.expires_at(),
            deadline,
            mode,
            generation: self.generation,
        };
        let bytes = ticket.retained_request_bytes();
        self.tickets
            .insert(clock, ticket)
            .map_err(|_| Unavailable)?;
        self.retained.insert(
            entry.id.clone(),
            Retained {
                tenant: tenant.clone(),
                pool,
                expiry: entry.expiry,
                inline_deadline: (mode == DeepPathMode::Inline).then_some(deadline),
                bytes,
            },
        );
        // A new arrival cannot accumulate credit while idle. A continuously
        // backlogged tenant must keep its place when other tenants run.
        if lane.queued.is_empty() {
            lane.finish = lane.finish.max(workers.virtual_time);
        }
        lane.queued.push_back(entry);
        Ok(if projected > deadline {
            Admission::Pending
        } else {
            Admission::Wait(mode, deadline)
        })
    }

    /// Claim a job from one dedicated pool. First restore each tenant's
    /// reservation. Share remaining capacity by weighted virtual finish time.
    ///
    /// # Errors
    /// Returns unavailable for invalid state or a clock rollback.
    pub fn take(
        &mut self,
        clock: &dyn Clock,
        pool: Pool,
    ) -> Result<Option<Assignment>, Unavailable> {
        self.advance(clock)?;
        let workers = self.pools.get_mut(&pool).ok_or(Unavailable)?;
        if workers.lanes.values().map(|l| l.running).sum::<usize>() >= workers.capacity {
            return Ok(None);
        }
        let next = workers
            .lanes
            .iter()
            .filter(|(_, l)| !l.queued.is_empty())
            .min_by_key(|(_, l)| {
                if l.running < usize::from(l.share.reserved.get()) {
                    return (false, l.last_reserved);
                }
                let increment = 1_000_000u128.div_ceil(u128::from(l.share.weight.get()));
                (true, l.finish.saturating_add(increment))
            })
            .map(|(k, _)| k.clone());
        let Some(tenant) = next else {
            return Ok(None);
        };
        let lane = workers.lanes.get_mut(&tenant).ok_or(Unavailable)?;
        if lane.running < usize::from(lane.share.reserved.get()) {
            // Guaranteed capacity is never charged against the spare share.
            workers.turn = workers.turn.checked_add(1).ok_or(Unavailable)?;
            lane.last_reserved = workers.turn;
        } else {
            let cost = 1_000_000u128.div_ceil(u128::from(lane.share.weight.get()));
            let start = lane.finish;
            lane.finish = start.checked_add(cost).ok_or(Unavailable)?;
            workers.virtual_time = workers.virtual_time.max(start);
        }
        let entry = lane.queued.pop_front().ok_or(Unavailable)?;
        self.active
            .insert(entry.generation, (pool, tenant.clone(), entry.expiry));
        Ok(Some(Assignment {
            owner: self.owner.clone(),
            tenant,
            pool,
            entry,
        }))
    }

    /// Complete one private assignment. Malformed model output requires approval.
    /// An inline timeout raises taint and voids its ticket even if a late answer
    /// was aligned. A hold verdict is still subject to a separate retry check.
    ///
    /// # Errors
    /// Lost, mismatched, expired and unknown assignments fail closed.
    pub fn finish(
        &mut self,
        clock: &dyn Clock,
        job: Assignment,
        response: &str,
    ) -> Result<DeepPathOutcome, Unavailable> {
        let now = self.advance(clock)?;
        let e = job.entry;
        if !Arc::ptr_eq(&self.owner, &job.owner)
            || self.active.remove(&e.generation) != Some((job.pool, job.tenant, e.expiry))
        {
            return Err(Unavailable);
        }
        let late = e.mode == DeepPathMode::Inline && now >= e.deadline;
        let verdict = if late {
            crate::AuditVerdict::NotAligned
        } else {
            AuditorResponse::parse_fail_closed(response).verdict
        };
        let status = self
            .tickets
            .record_verdict(clock, &e.id, verdict)
            .map_err(|_| Unavailable)?;
        if status == PendingTicketState::Voided {
            self.retained.get_mut(&e.id).ok_or(Unavailable)?.bytes = 0;
            if verdict == crate::AuditVerdict::Aligned {
                return Err(Unavailable);
            }
        }
        Ok(if late {
            handle_inline_timeout_or_shed()
        } else {
            apply_audit_verdict(verdict)
        })
    }

    /// Redeem once after independent, current retry authorization.
    ///
    /// # Errors
    /// Wrong tree, expiry, replay or missing permission cannot produce bytes.
    pub fn redeem(
        &mut self,
        clock: &dyn Clock,
        tenant: &Namespace,
        id: &TicketId,
        tree: &Txn,
        check: RetryPolicyCheck,
    ) -> Result<TicketRedemption, Unavailable> {
        let now = self.advance(clock)?;
        let item = self.retained.get_mut(id).ok_or(Unavailable)?;
        if &item.tenant != tenant || item.inline_deadline.is_some_and(|end| now >= end) {
            return Err(Unavailable);
        }
        let redemption = self
            .tickets
            .redeem(clock, id, tree, check)
            .map_err(|_| Unavailable)?;
        if !matches!(redemption, TicketRedemption::PromotedToApproval) {
            item.bytes = 0;
        }
        Ok(redemption)
    }
}
