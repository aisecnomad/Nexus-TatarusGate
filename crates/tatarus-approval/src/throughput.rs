//! Approval capacity, priority lanes, duplicate suppression, and pressure alerts
//! (`APR-101..111`, `APR-117..122`).
//!
//! Approvers are a finite human resource: an attacker who cannot bypass a policy
//! gate may try to flood queues until approvers rubber-stamp or legitimate work
//! starves. [`ThroughputGovernor`] enforces deterministic per-tree, per-agent,
//! per-user, per-team, and per-group bounds, suppresses duplicates and recent
//! denials, publishes the four per-group health measures, and emits security
//! alerts naming the offending source when queue pressure becomes anomalous.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use tatarus_core::{
    GroupName, Namespace, Reason, Sha256Digest, SpiffeId, Subject, TicketId, Txn, UnixMillis,
};

const ONE_HOUR: Duration = Duration::from_secs(60 * 60);

/// Maximum concurrent pending tickets tracked by [`ThroughputGovernor`] (`AG-AUD-059`).
pub const MAX_PENDING_TICKETS: usize = 4_096;

/// Maximum distinct identities, trees, denial-memory entries, or groups tracked per map (`AG-AUD-059`).
pub const MAX_TRACKED_KEYS: usize = 4_096;

/// Minimum elapsed time between background map cleanup sweeps (`AG-AUD-059`).
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Maximum lifetime of per-tree denial/suspension state (`24 hours`, matching [`crate::MAX_ASYNC_TTL`]).
pub const TREE_STATE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Priority lanes served by the Approval Broker (`APR-109`), ordered lowest to highest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lane {
    /// Asynchronous background/batch work nobody is blocking on interactively.
    Batch,
    /// Interactive call waiting on a named approver group.
    InteractiveGroup,
    /// Interactive call waiting on the requesting user in `sub` themselves.
    InteractivePersonal,
}

/// Tunable capacity and fatigue thresholds; [`Default`] matches the specification (`APR-102..111`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThroughputLimits {
    /// Maximum concurrent pending tickets on one delegation tree (`3`, `APR-102`).
    pub per_tree_pending: usize,
    /// Denials on one tree that suspend the tree (`3`, `APR-103`).
    pub denials_to_suspend_tree: u32,
    /// Maximum new approval tickets per hour from one requesting agent (`12`, `APR-104`).
    pub per_agent_hour: usize,
    /// Maximum new approval tickets per hour from one principal (`12`, `APR-105`).
    pub per_user_hour: usize,
    /// Maximum new approval tickets per hour from one tenant/team (`60`, `APR-106`).
    pub per_team_hour: usize,
    /// Maximum concurrent pending tickets in one approver group (`10`, `APR-107`).
    pub per_group_pending: usize,
    /// Window during which a denied `request_key` is auto-denied without re-asking (`15m`, `APR-111`).
    pub denial_memory: Duration,
    /// `Retry-After` seconds returned with HTTP 503 when a group queue sheds/refuses (`APR-108`).
    pub group_retry_after_secs: u32,
    /// Minimum group queue occupancy before checking single-source dominance (`APR-121`).
    pub source_dominance_min_pending: usize,
    /// Numerator/denominator percentage (`> 50%`, i.e., strict majority) for single-source dominance (`APR-121`).
    pub source_dominance_pct: u8,
    /// Minimum resolved tickets in a group before checking expired/shed share (`APR-120`).
    pub expired_shed_min_resolved: u64,
    /// Percentage (`0..=100`) of expired+shed resolutions that triggers a pressure alert (`APR-120`).
    pub expired_shed_alert_pct: u8,
    /// Hourly arrival ceiling per group above which an arrival-band alert fires (`APR-119`).
    pub group_hourly_arrival_band_max: usize,
}

impl Default for ThroughputLimits {
    fn default() -> Self {
        Self {
            per_tree_pending: 3,
            denials_to_suspend_tree: 3,
            per_agent_hour: 12,
            per_user_hour: 12,
            per_team_hour: 60,
            per_group_pending: 10,
            denial_memory: Duration::from_secs(15 * 60),
            group_retry_after_secs: 60,
            source_dominance_min_pending: 4,
            source_dominance_pct: 50,
            expired_shed_min_resolved: 5,
            expired_shed_alert_pct: 40,
            group_hourly_arrival_band_max: 30,
        }
    }
}

/// Verified identities and routing attributes of an incoming approval request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// Candidate ticket ID to assign if admitted as a new ticket.
    pub ticket_id: TicketId,
    /// Logical request identity ([`crate::ApprovalSubject::request_key`]).
    pub request_key: Sha256Digest,
    /// Delegation tree (`txn`).
    pub txn: Txn,
    /// Requesting agent (`SpiffeId`).
    pub agent: SpiffeId,
    /// Originating principal (`sub`).
    pub sub: Subject,
    /// Owning team / tenant namespace.
    pub team: Namespace,
    /// Target approver group, if any holding rule names a group.
    pub group: Option<GroupName>,
    /// Priority lane.
    pub lane: Lane,
}

/// Why a request was refused before creating a ticket (`APR-102..108`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThroughputRefusal {
    /// Delegation tree was suspended after repeated denials (`403`, [`Reason::TreeSuspended`]).
    TreeSuspended,
    /// Tree already holds `per_tree_pending` pending tickets (`429`, [`Reason::ApprovalLimit`]).
    TreePendingCap,
    /// Requesting agent exceeded `per_agent_hour` (`429`, [`Reason::ApprovalLimit`]).
    AgentHourlyRate,
    /// User/subject exceeded `per_user_hour` (`429`, [`Reason::ApprovalLimit`]).
    UserHourlyRate,
    /// Team exceeded `per_team_hour` (`429`, [`Reason::ApprovalLimit`]).
    TeamHourlyRate,
    /// Approver group queue is full and no lower-priority ticket could be shed (`503`, [`Reason::ApprovalCapacity`]).
    GroupQueueFull {
        /// Recommended `Retry-After` header in seconds.
        retry_after_secs: u32,
    },
}

impl ThroughputRefusal {
    /// Maps this capacity outcome to its canonical [`Reason`].
    #[must_use]
    pub const fn reason(self) -> Reason {
        match self {
            Self::TreeSuspended => Reason::TreeSuspended,
            Self::TreePendingCap
            | Self::AgentHourlyRate
            | Self::UserHourlyRate
            | Self::TeamHourlyRate => Reason::ApprovalLimit,
            Self::GroupQueueFull { .. } => Reason::ApprovalCapacity,
        }
    }

    /// HTTP status code (`403` suspended, `429` requester throttle, `503` group capacity outage).
    #[must_use]
    pub const fn http_status(self) -> u16 {
        self.reason().http_status()
    }
}

/// Result of submitting an [`ApprovalRequest`] to [`ThroughputGovernor::admit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionOutcome {
    /// Admitted as a brand-new pending ticket; `shed_ticket` names a lower-lane
    /// ticket evicted to make room when the group queue was full (`APR-108`, `APR-109`).
    Admitted {
        /// Assigned ticket ID.
        ticket_id: TicketId,
        /// Evicted lower-lane ticket ID, if one gave way.
        shed_ticket: Option<TicketId>,
        /// Security pressure alerts triggered by this arrival (`APR-119..122`).
        alerts: Vec<ApprovalPressureAlert>,
    },
    /// Identical `(txn, request_key)` is already pending; caller joins it without creating a second ticket (`APR-110`).
    JoinedExisting {
        /// Existing pending ticket ID.
        ticket_id: TicketId,
    },
    /// Identical `request_key` was denied within `denial_memory`; denied immediately without asking (`APR-111`).
    SuppressedRecentDenial {
        /// Previously denied ticket ID.
        denied_ticket_id: TicketId,
    },
    /// Refused by a rate, tree, or group-queue limit.
    Refused {
        /// Specific refusal cause.
        refusal: ThroughputRefusal,
        /// Security pressure alerts triggered by this refusal (`APR-119..122`).
        alerts: Vec<ApprovalPressureAlert>,
    },
}

/// Terminal disposition reported back to [`ThroughputGovernor::resolve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionKind {
    /// Ticket was approved by all required approvers.
    Approved {
        /// Whether any approver decided faster than human reading speed (`APR-118`).
        fast_decision: bool,
    },
    /// Ticket was explicitly denied by an approver.
    Denied,
    /// Ticket expired without collecting approvals.
    Expired,
    /// Ticket was voided (for example preview drift or wrong entry codes).
    Voided,
}

/// Published per-group operational and security health metrics (`APR-117`, `APR-118`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupMetrics {
    /// Total requests targeting this group (admitted + shed/refused at group cap).
    pub arrivals: u64,
    /// Completed human decisions (`Approved` + `Denied`).
    pub decisions: u64,
    /// Sum of decision latencies in milliseconds across completed human decisions.
    pub total_decision_ms: u64,
    /// Number of approved tickets.
    pub approved_count: u64,
    /// Number of tickets that expired or were shed/refused at group capacity.
    pub expired_or_shed_count: u64,
    /// Number of approvals flagged as faster than human reading speed (`APR-118`).
    pub fast_decisions: u64,
}

impl GroupMetrics {
    /// Mean time to human decision in milliseconds, or `None` when `decisions == 0`.
    #[must_use]
    pub const fn mean_decision_ms(&self) -> Option<u64> {
        self.total_decision_ms.checked_div(self.decisions)
    }
}

/// Kind of anomalous approval-queue pressure (`APR-119..122`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PressureKind {
    /// Group hourly arrivals exceeded `group_hourly_arrival_band_max` (`APR-119`).
    ArrivalBandExceeded,
    /// Share of expired or shed tickets crossed `expired_shed_alert_pct` (`APR-120`).
    ExpiredOrShedShareHigh,
    /// A single requesting agent accounts for most of the group's pending queue (`APR-121`).
    SingleSourceDominatesQueue,
}

/// Security signal naming the workload and principal driving anomalous queue pressure (`APR-122`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPressureAlert {
    /// Affected approver group.
    pub group: GroupName,
    /// Specific pressure condition triggered.
    pub kind: PressureKind,
    /// Offending or dominant requesting workload (`APR-122`, `APR-123`).
    pub source_agent: SpiffeId,
    /// Originating principal (`sub`) associated with the offending source.
    pub source_sub: Subject,
}

/// Snapshot of current entry counts across [`ThroughputGovernor`] tracking maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovernorMapSizes {
    /// Pending tickets currently held.
    pub pending: usize,
    /// `(txn, request_key)` pending deduplication entries.
    pub pending_by_request_key: usize,
    /// Recent-denial suppression entries.
    pub recent_denials: usize,
    /// Per-tree denial counters.
    pub tree_denials: usize,
    /// Suspended tree entries.
    pub suspended_trees: usize,
    /// Per-agent hourly arrival queues.
    pub agent_arrivals: usize,
    /// Per-user hourly arrival queues.
    pub user_arrivals: usize,
    /// Per-team hourly arrival queues.
    pub team_arrivals: usize,
    /// Per-group hourly arrival queues.
    pub group_arrivals_window: usize,
    /// Per-group health metric entries.
    pub group_metrics: usize,
}

#[derive(Debug, Clone)]
struct PendingEntry {
    ticket_id: TicketId,
    request_key: Sha256Digest,
    txn: Txn,
    agent: SpiffeId,
    sub: Subject,
    group: Option<GroupName>,
    lane: Lane,
    created_at: UnixMillis,
}

#[derive(Debug, Clone)]
struct DenialMemoryEntry {
    ticket_id: TicketId,
    denied_at: UnixMillis,
}

#[derive(Debug, Clone, Copy)]
struct TreeDenialEntry {
    count: u32,
    last_seen: UnixMillis,
}

#[derive(Debug, Clone, Default)]
struct GroupMetricsEntry {
    metrics: GroupMetrics,
    last_seen: UnixMillis,
}

/// Deterministic approval throughput, duplicate-suppression, and pressure-alert governor.
#[derive(Debug, Default)]
pub struct ThroughputGovernor {
    limits: ThroughputLimits,
    pending: BTreeMap<TicketId, PendingEntry>,
    pending_by_request_key: BTreeMap<(Txn, Sha256Digest), TicketId>,
    recent_denials: BTreeMap<Sha256Digest, DenialMemoryEntry>,
    tree_denials: BTreeMap<Txn, TreeDenialEntry>,
    suspended_trees: BTreeMap<Txn, UnixMillis>,
    suspension_overflow_at: Option<UnixMillis>,
    agent_arrivals: BTreeMap<SpiffeId, VecDeque<UnixMillis>>,
    user_arrivals: BTreeMap<Subject, VecDeque<UnixMillis>>,
    team_arrivals: BTreeMap<Namespace, VecDeque<UnixMillis>>,
    group_arrivals_window: BTreeMap<GroupName, VecDeque<UnixMillis>>,
    group_metrics: BTreeMap<GroupName, GroupMetricsEntry>,
    last_sweep: Option<UnixMillis>,
}

impl ThroughputGovernor {
    /// Creates a governor with explicit [`ThroughputLimits`].
    #[must_use]
    pub fn new(limits: ThroughputLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// Configured limits.
    #[must_use]
    pub const fn limits(&self) -> &ThroughputLimits {
        &self.limits
    }

    /// Whether `txn` has been suspended after repeated approval denials (`APR-103`),
    /// or the suspension table overflowed (fail closed until TTL expiry).
    #[must_use]
    pub fn is_tree_suspended(&self, txn: &Txn) -> bool {
        self.suspension_overflow_at.is_some() || self.suspended_trees.contains_key(txn)
    }

    /// Published metrics for `group` (`APR-117`).
    #[must_use]
    pub fn group_metrics(&self, group: &GroupName) -> Option<&GroupMetrics> {
        self.group_metrics.get(group).map(|entry| &entry.metrics)
    }

    /// Current entry counts across all bounded internal tracking maps (`AG-AUD-059`).
    #[must_use]
    pub fn map_sizes(&self) -> GovernorMapSizes {
        GovernorMapSizes {
            pending: self.pending.len(),
            pending_by_request_key: self.pending_by_request_key.len(),
            recent_denials: self.recent_denials.len(),
            tree_denials: self.tree_denials.len(),
            suspended_trees: self.suspended_trees.len(),
            agent_arrivals: self.agent_arrivals.len(),
            user_arrivals: self.user_arrivals.len(),
            team_arrivals: self.team_arrivals.len(),
            group_arrivals_window: self.group_arrivals_window.len(),
            group_metrics: self.group_metrics.len(),
        }
    }

    /// Evaluates capacity, duplicate suppression, and priority-lane shedding for `req`.
    pub fn admit(&mut self, req: ApprovalRequest, now: UnixMillis) -> AdmissionOutcome {
        self.maybe_sweep(now);

        if let Some(overflow_at) = self.suspension_overflow_at {
            if now >= overflow_at && now.since(overflow_at) >= TREE_STATE_TTL {
                self.suspension_overflow_at = None;
            } else {
                return AdmissionOutcome::Refused {
                    refusal: ThroughputRefusal::TreeSuspended,
                    alerts: Vec::new(),
                };
            }
        }

        if let Some(&suspended_at) = self.suspended_trees.get(&req.txn) {
            if now >= suspended_at && now.since(suspended_at) >= TREE_STATE_TTL {
                let _ = self.suspended_trees.remove(&req.txn);
            } else {
                return AdmissionOutcome::Refused {
                    refusal: ThroughputRefusal::TreeSuspended,
                    alerts: Vec::new(),
                };
            }
        }

        // 1. Recent denial suppression (`APR-111`) runs before bothering any queue.
        if let Some(denied) = self.recent_denials.get(&req.request_key) {
            if now >= denied.denied_at && now.since(denied.denied_at) >= self.limits.denial_memory {
                let _ = self.recent_denials.remove(&req.request_key);
            } else {
                return AdmissionOutcome::SuppressedRecentDenial {
                    denied_ticket_id: denied.ticket_id.clone(),
                };
            }
        }

        // 2. Duplicate suppression (`APR-110`, `AG-AUD-059`): join an identical
        //    pending ticket ONLY within the same delegation tree (`txn`).
        let dedup_key = (req.txn.clone(), req.request_key);
        if let Some(existing_id) = self.pending_by_request_key.get(&dedup_key) {
            return AdmissionOutcome::JoinedExisting {
                ticket_id: existing_id.clone(),
            };
        }

        // 3. Per-tree pending cap (`APR-102`).
        let tree_pending = self.pending.values().filter(|e| e.txn == req.txn).count();
        if tree_pending >= self.limits.per_tree_pending {
            return AdmissionOutcome::Refused {
                refusal: ThroughputRefusal::TreePendingCap,
                alerts: Vec::new(),
            };
        }

        // 4. Sliding 1-hour rate limits per agent, user, and team (`APR-104..106`),
        //    checking existing queues without allocating entries on refusal.
        let agent_count = self
            .agent_arrivals
            .get_mut(&req.agent)
            .map_or(0, |q| window_len(q, now, ONE_HOUR));
        if agent_count >= self.limits.per_agent_hour {
            return AdmissionOutcome::Refused {
                refusal: ThroughputRefusal::AgentHourlyRate,
                alerts: Vec::new(),
            };
        }
        let user_count = self
            .user_arrivals
            .get_mut(&req.sub)
            .map_or(0, |q| window_len(q, now, ONE_HOUR));
        if user_count >= self.limits.per_user_hour {
            return AdmissionOutcome::Refused {
                refusal: ThroughputRefusal::UserHourlyRate,
                alerts: Vec::new(),
            };
        }
        let team_count = self
            .team_arrivals
            .get_mut(&req.team)
            .map_or(0, |q| window_len(q, now, ONE_HOUR));
        if team_count >= self.limits.per_team_hour {
            return AdmissionOutcome::Refused {
                refusal: ThroughputRefusal::TeamHourlyRate,
                alerts: Vec::new(),
            };
        }

        // 5. Global pending cap check before group accounting when no group can shed.
        if self.pending.len() >= MAX_PENDING_TICKETS {
            self.prune_expired_pending(now);
        }

        // 6. Approver group queue cap & priority-lane eviction (`APR-107..109`).
        let mut shed_ticket: Option<TicketId> = None;
        if let Some(group) = &req.group {
            self.record_group_arrival_metric(group, now);
            record_bounded_arrival(
                &mut self.group_arrivals_window,
                group.clone(),
                now,
                ONE_HOUR,
            );

            let group_pending_count = self
                .pending
                .values()
                .filter(|e| e.group.as_ref() == Some(group))
                .count();
            if group_pending_count >= self.limits.per_group_pending {
                // Find oldest pending ticket in this group with strictly lower priority lane.
                let candidate = self
                    .pending
                    .values()
                    .filter(|e| e.group.as_ref() == Some(group) && e.lane < req.lane)
                    .min_by_key(|e| (e.lane, e.created_at))
                    .map(|e| e.ticket_id.clone());

                if let Some(victim_id) = candidate {
                    if let Some(victim) = self.pending.remove(&victim_id) {
                        let _ = self
                            .pending_by_request_key
                            .remove(&(victim.txn, victim.request_key));
                    }
                    self.record_group_expired_or_shed(group, now);
                    shed_ticket = Some(victim_id);
                } else {
                    self.record_group_expired_or_shed(group, now);
                    let alerts = self.evaluate_group_pressure(group, &req.agent, &req.sub, now);
                    return AdmissionOutcome::Refused {
                        refusal: ThroughputRefusal::GroupQueueFull {
                            retry_after_secs: self.limits.group_retry_after_secs,
                        },
                        alerts,
                    };
                }
            }
        }

        if self.pending.len() >= MAX_PENDING_TICKETS {
            // Priority-lane protection across the global table: shed the oldest
            // pending ticket in a strictly lower priority lane so Batch volume
            // cannot starve Interactive or Emergency tickets (`APR-108`, `APR-109`).
            let global_victim = self
                .pending
                .values()
                .filter(|e| e.lane < req.lane)
                .min_by_key(|e| (e.lane, e.created_at))
                .map(|e| e.ticket_id.clone());

            if let Some(victim_id) = global_victim {
                if let Some(victim) = self.pending.remove(&victim_id) {
                    let _ = self
                        .pending_by_request_key
                        .remove(&(victim.txn, victim.request_key));
                    if let Some(victim_group) = victim.group {
                        self.record_group_expired_or_shed(&victim_group, now);
                    }
                }
                if shed_ticket.is_none() {
                    shed_ticket = Some(victim_id);
                }
            } else {
                let refusal = if req.group.is_some() {
                    ThroughputRefusal::GroupQueueFull {
                        retry_after_secs: self.limits.group_retry_after_secs,
                    }
                } else {
                    ThroughputRefusal::TeamHourlyRate
                };
                return AdmissionOutcome::Refused {
                    refusal,
                    alerts: Vec::new(),
                };
            }
        }

        // Commit arrival into bounded sliding windows and pending table.
        record_bounded_arrival(&mut self.agent_arrivals, req.agent.clone(), now, ONE_HOUR);
        record_bounded_arrival(&mut self.user_arrivals, req.sub.clone(), now, ONE_HOUR);
        record_bounded_arrival(&mut self.team_arrivals, req.team, now, ONE_HOUR);

        let ticket_id = req.ticket_id.clone();
        let group_opt = req.group.clone();
        let source_agent = req.agent.clone();
        let source_sub = req.sub.clone();

        self.pending_by_request_key
            .insert(dedup_key, ticket_id.clone());
        self.pending.insert(
            ticket_id.clone(),
            PendingEntry {
                ticket_id: ticket_id.clone(),
                request_key: req.request_key,
                txn: req.txn,
                agent: req.agent,
                sub: req.sub,
                group: req.group,
                lane: req.lane,
                created_at: now,
            },
        );

        let alerts = match &group_opt {
            Some(group) => self.evaluate_group_pressure(group, &source_agent, &source_sub, now),
            None => Vec::new(),
        };

        AdmissionOutcome::Admitted {
            ticket_id,
            shed_ticket,
            alerts,
        }
    }

    /// Records completion/expiry of a pending ticket, updating metrics, denial memory,
    /// tree suspension, and returning any triggered [`ApprovalPressureAlert`]s.
    pub fn resolve(
        &mut self,
        ticket_id: &TicketId,
        kind: ResolutionKind,
        now: UnixMillis,
    ) -> Vec<ApprovalPressureAlert> {
        let Some(entry) = self.pending.remove(ticket_id) else {
            return Vec::new();
        };
        let _ = self
            .pending_by_request_key
            .remove(&(entry.txn.clone(), entry.request_key));
        let latency_ms = u64::try_from(now.since(entry.created_at).as_millis()).unwrap_or(u64::MAX);

        match kind {
            ResolutionKind::Approved { fast_decision } => {
                if let Some(group) = &entry.group {
                    let g = self.ensure_group_metrics(group, now);
                    g.metrics.decisions = g.metrics.decisions.saturating_add(1);
                    g.metrics.approved_count = g.metrics.approved_count.saturating_add(1);
                    g.metrics.total_decision_ms =
                        g.metrics.total_decision_ms.saturating_add(latency_ms);
                    if fast_decision {
                        g.metrics.fast_decisions = g.metrics.fast_decisions.saturating_add(1);
                    }
                    g.last_seen = now;
                }
            }
            ResolutionKind::Denied => {
                self.record_recent_denial(entry.request_key, entry.ticket_id, now);
                let new_count = self.record_tree_denial(entry.txn.clone(), now);
                if new_count >= self.limits.denials_to_suspend_tree {
                    self.record_suspended_tree(entry.txn, now);
                }
                if let Some(group) = &entry.group {
                    let g = self.ensure_group_metrics(group, now);
                    g.metrics.decisions = g.metrics.decisions.saturating_add(1);
                    g.metrics.total_decision_ms =
                        g.metrics.total_decision_ms.saturating_add(latency_ms);
                    g.last_seen = now;
                }
            }
            ResolutionKind::Expired => {
                if let Some(group) = &entry.group {
                    self.record_group_expired_or_shed(group, now);
                }
            }
            ResolutionKind::Voided => {}
        }

        match &entry.group {
            Some(group) => self.evaluate_group_pressure(group, &entry.agent, &entry.sub, now),
            None => Vec::new(),
        }
    }

    fn maybe_sweep(&mut self, now: UnixMillis) {
        if let Some(prev) = self.last_sweep {
            if now < prev {
                // Clock rolled back: reset watermark without evicting active windows.
                self.last_sweep = Some(now);
                return;
            }
            if now.since(prev) < SWEEP_INTERVAL {
                return;
            }
        }
        self.last_sweep = Some(now);
        self.prune_denials(now);
        prune_arrival_map(&mut self.agent_arrivals, now, ONE_HOUR);
        prune_arrival_map(&mut self.user_arrivals, now, ONE_HOUR);
        prune_arrival_map(&mut self.team_arrivals, now, ONE_HOUR);
        prune_arrival_map(&mut self.group_arrivals_window, now, ONE_HOUR);
        self.tree_denials
            .retain(|_, e| now < e.last_seen || now.since(e.last_seen) < TREE_STATE_TTL);
        self.suspended_trees
            .retain(|_, ts| now < *ts || now.since(*ts) < TREE_STATE_TTL);
        if let Some(overflow_at) = self.suspension_overflow_at
            && now >= overflow_at
            && now.since(overflow_at) >= TREE_STATE_TTL
        {
            self.suspension_overflow_at = None;
        }
        self.prune_expired_pending(now);
    }

    fn prune_denials(&mut self, now: UnixMillis) {
        let ttl = self.limits.denial_memory;
        self.recent_denials
            .retain(|_, d| now < d.denied_at || now.since(d.denied_at) < ttl);
    }

    fn prune_expired_pending(&mut self, now: UnixMillis) {
        let expired_ids: Vec<TicketId> = self
            .pending
            .iter()
            .filter_map(|(id, e)| {
                (now >= e.created_at && now.since(e.created_at) >= TREE_STATE_TTL)
                    .then_some(id.clone())
            })
            .collect();
        for id in expired_ids {
            if let Some(entry) = self.pending.remove(&id) {
                let _ = self
                    .pending_by_request_key
                    .remove(&(entry.txn, entry.request_key));
            }
        }
    }

    fn record_recent_denial(
        &mut self,
        request_key: Sha256Digest,
        ticket_id: TicketId,
        now: UnixMillis,
    ) {
        if !self.recent_denials.contains_key(&request_key)
            && self.recent_denials.len() >= MAX_TRACKED_KEYS
        {
            self.prune_denials(now);
            while self.recent_denials.len() >= MAX_TRACKED_KEYS {
                let oldest = self
                    .recent_denials
                    .iter()
                    .min_by_key(|(_, e)| e.denied_at)
                    .map(|(k, _)| *k);
                let Some(key) = oldest else {
                    break;
                };
                let _ = self.recent_denials.remove(&key);
            }
        }
        self.recent_denials.insert(
            request_key,
            DenialMemoryEntry {
                ticket_id,
                denied_at: now,
            },
        );
    }

    fn record_tree_denial(&mut self, txn: Txn, now: UnixMillis) -> u32 {
        if !self.tree_denials.contains_key(&txn) && self.tree_denials.len() >= MAX_TRACKED_KEYS {
            self.tree_denials
                .retain(|_, e| now < e.last_seen || now.since(e.last_seen) < TREE_STATE_TTL);
            if self.tree_denials.len() >= MAX_TRACKED_KEYS {
                // Fail closed: never evict another tree's active denial counter
                // (which would let a denial flood reset a victim tree's count).
                // Escalate this denied tree directly to suspension instead.
                return self.limits.denials_to_suspend_tree;
            }
        }
        let entry = self.tree_denials.entry(txn).or_insert(TreeDenialEntry {
            count: 0,
            last_seen: now,
        });
        entry.count = entry.count.saturating_add(1);
        entry.last_seen = now;
        entry.count
    }

    fn record_suspended_tree(&mut self, txn: Txn, now: UnixMillis) {
        if !self.suspended_trees.contains_key(&txn)
            && self.suspended_trees.len() >= MAX_TRACKED_KEYS
        {
            self.suspended_trees
                .retain(|_, ts| now < *ts || now.since(*ts) < TREE_STATE_TTL);
            if self.suspended_trees.len() >= MAX_TRACKED_KEYS {
                // Fail closed: never evict an active suspended tree to make room.
                // Mark the suspension table saturated until TREE_STATE_TTL elapses.
                self.suspension_overflow_at = Some(now);
                return;
            }
        }
        self.suspended_trees.insert(txn, now);
    }

    fn ensure_group_metrics(
        &mut self,
        group: &GroupName,
        now: UnixMillis,
    ) -> &mut GroupMetricsEntry {
        if !self.group_metrics.contains_key(group) && self.group_metrics.len() >= MAX_TRACKED_KEYS {
            while self.group_metrics.len() >= MAX_TRACKED_KEYS {
                let evict = self
                    .group_metrics
                    .iter()
                    .filter(|(g, _)| !self.pending.values().any(|p| p.group.as_ref() == Some(*g)))
                    .min_by_key(|(_, e)| e.last_seen)
                    .or_else(|| self.group_metrics.iter().min_by_key(|(_, e)| e.last_seen))
                    .map(|(g, _)| g.clone());
                let Some(key) = evict else {
                    break;
                };
                let _ = self.group_metrics.remove(&key);
            }
        }
        self.group_metrics
            .entry(group.clone())
            .or_insert_with(|| GroupMetricsEntry {
                metrics: GroupMetrics::default(),
                last_seen: now,
            })
    }

    fn record_group_arrival_metric(&mut self, group: &GroupName, now: UnixMillis) {
        let g = self.ensure_group_metrics(group, now);
        g.metrics.arrivals = g.metrics.arrivals.saturating_add(1);
        g.last_seen = now;
    }

    fn record_group_expired_or_shed(&mut self, group: &GroupName, now: UnixMillis) {
        let g = self.ensure_group_metrics(group, now);
        g.metrics.expired_or_shed_count = g.metrics.expired_or_shed_count.saturating_add(1);
        g.last_seen = now;
    }

    fn evaluate_group_pressure(
        &mut self,
        group: &GroupName,
        fallback_agent: &SpiffeId,
        fallback_sub: &Subject,
        now: UnixMillis,
    ) -> Vec<ApprovalPressureAlert> {
        let mut alerts = Vec::new();

        // 1. Hourly arrival band check (`APR-119`).
        let arrivals_in_hour = self
            .group_arrivals_window
            .get_mut(group)
            .map_or(0, |q| window_len(q, now, ONE_HOUR));
        if arrivals_in_hour > self.limits.group_hourly_arrival_band_max {
            alerts.push(ApprovalPressureAlert {
                group: group.clone(),
                kind: PressureKind::ArrivalBandExceeded,
                source_agent: fallback_agent.clone(),
                source_sub: fallback_sub.clone(),
            });
        }

        // 2. Expired or shed share check (`APR-120`).
        if let Some(entry) = self.group_metrics.get(group) {
            let m = &entry.metrics;
            let resolved_total = m.decisions.saturating_add(m.expired_or_shed_count);
            if resolved_total >= self.limits.expired_shed_min_resolved
                && m.expired_or_shed_count.saturating_mul(100)
                    >= resolved_total.saturating_mul(u64::from(self.limits.expired_shed_alert_pct))
            {
                alerts.push(ApprovalPressureAlert {
                    group: group.clone(),
                    kind: PressureKind::ExpiredOrShedShareHigh,
                    source_agent: fallback_agent.clone(),
                    source_sub: fallback_sub.clone(),
                });
            }
        }

        // 3. Single-source queue dominance check (`APR-121`, `APR-122`).
        let mut by_agent: BTreeMap<&SpiffeId, (usize, &Subject)> = BTreeMap::new();
        let mut group_pending_total: usize = 0;
        for entry in self.pending.values() {
            if entry.group.as_ref() == Some(group) {
                group_pending_total = group_pending_total.saturating_add(1);
                let slot = by_agent.entry(&entry.agent).or_insert((0, &entry.sub));
                slot.0 = slot.0.saturating_add(1);
            }
        }
        if group_pending_total >= self.limits.source_dominance_min_pending
            && let Some((&top_agent, &(top_count, top_sub))) =
                by_agent.iter().max_by_key(|(_, (cnt, _))| *cnt)
            && top_count.saturating_mul(100)
                > group_pending_total.saturating_mul(usize::from(self.limits.source_dominance_pct))
        {
            alerts.push(ApprovalPressureAlert {
                group: group.clone(),
                kind: PressureKind::SingleSourceDominatesQueue,
                source_agent: top_agent.clone(),
                source_sub: top_sub.clone(),
            });
        }

        alerts
    }
}

fn prune_arrival_map<K: Ord>(
    map: &mut BTreeMap<K, VecDeque<UnixMillis>>,
    now: UnixMillis,
    window: Duration,
) {
    map.retain(|_, q| window_len(q, now, window) > 0);
}

fn record_bounded_arrival<K: Ord + Clone>(
    map: &mut BTreeMap<K, VecDeque<UnixMillis>>,
    key: K,
    now: UnixMillis,
    window: Duration,
) {
    if !map.contains_key(&key) && map.len() >= MAX_TRACKED_KEYS {
        prune_arrival_map(map, now, window);
        while map.len() >= MAX_TRACKED_KEYS {
            let oldest = map
                .iter()
                .min_by_key(|(_, q)| q.back().copied())
                .map(|(k, _)| k.clone());
            let Some(evict_key) = oldest else {
                break;
            };
            let _ = map.remove(&evict_key);
        }
    }
    let queue = map.entry(key).or_default();
    let _ = window_len(queue, now, window);
    queue.push_back(now);
}

fn window_len(queue: &mut VecDeque<UnixMillis>, now: UnixMillis, window: Duration) -> usize {
    while let Some(&front) = queue.front() {
        if now >= front && now.since(front) >= window {
            let _ = queue.pop_front();
        } else {
            break;
        }
    }
    queue.len()
}
