//! Approval capacity, priority lanes, duplicate suppression, and pressure alerts
//! (`APR-101..111`, `APR-117..122`).
//!
//! Approvers are a finite human resource: an attacker who cannot bypass a policy
//! gate may try to flood queues until approvers rubber-stamp or legitimate work
//! starves. [`ThroughputGovernor`] enforces deterministic per-tree, per-agent,
//! per-user, per-team, and per-group bounds, suppresses duplicates and recent
//! denials, publishes the four per-group health measures, and emits security
//! alerts naming the offending source when queue pressure becomes anomalous.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use tatarus_core::{
    GroupName, Namespace, Reason, Sha256Digest, SpiffeId, Subject, TicketId, Txn, UnixMillis,
};

const ONE_HOUR: Duration = Duration::from_secs(60 * 60);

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
    /// Identical `request_key` is already pending; caller joins it without creating a second ticket (`APR-110`).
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
    expires_at: UnixMillis,
}

#[derive(Debug, Clone)]
struct GroupArrival {
    at: UnixMillis,
    agent: SpiffeId,
    sub: Subject,
}

#[derive(Debug, Clone)]
struct DenialMemoryEntry {
    ticket_id: TicketId,
    denied_at: UnixMillis,
}

/// Deterministic approval throughput, duplicate-suppression, and pressure-alert governor.
#[derive(Debug)]
pub struct ThroughputGovernor {
    limits: ThroughputLimits,
    default_pending_ttl: Duration,
    pending: BTreeMap<TicketId, PendingEntry>,
    pending_by_request_key: BTreeMap<Sha256Digest, TicketId>,
    recent_denials: BTreeMap<Sha256Digest, DenialMemoryEntry>,
    tree_denials: BTreeMap<Txn, u32>,
    suspended_trees: BTreeSet<Txn>,
    agent_arrivals: BTreeMap<SpiffeId, VecDeque<UnixMillis>>,
    user_arrivals: BTreeMap<Subject, VecDeque<UnixMillis>>,
    team_arrivals: BTreeMap<Namespace, VecDeque<UnixMillis>>,
    group_arrivals_window: BTreeMap<GroupName, VecDeque<GroupArrival>>,
    group_metrics: BTreeMap<GroupName, GroupMetrics>,
}

impl Default for ThroughputGovernor {
    fn default() -> Self {
        Self::new(ThroughputLimits::default())
    }
}

impl ThroughputGovernor {
    /// Creates a governor with explicit [`ThroughputLimits`].
    #[must_use]
    pub fn new(limits: ThroughputLimits) -> Self {
        Self {
            limits,
            default_pending_ttl: crate::MAX_ASYNC_TTL,
            pending: BTreeMap::new(),
            pending_by_request_key: BTreeMap::new(),
            recent_denials: BTreeMap::new(),
            tree_denials: BTreeMap::new(),
            suspended_trees: BTreeSet::new(),
            agent_arrivals: BTreeMap::new(),
            user_arrivals: BTreeMap::new(),
            team_arrivals: BTreeMap::new(),
            group_arrivals_window: BTreeMap::new(),
            group_metrics: BTreeMap::new(),
        }
    }

    /// Overrides the default TTL applied to pending entries admitted via
    /// [`Self::admit`] when no explicit per-ticket `expires_at` is supplied (`CCA-035`).
    ///
    /// A zero TTL is clamped to 1 second so pending entries are never instantaneously pruned.
    #[must_use]
    pub fn with_pending_ttl(mut self, ttl: Duration) -> Self {
        self.default_pending_ttl = if ttl.is_zero() {
            Duration::from_secs(1)
        } else {
            ttl.min(crate::MAX_ASYNC_TTL)
        };
        self
    }

    /// Configured limits.
    #[must_use]
    pub const fn limits(&self) -> &ThroughputLimits {
        &self.limits
    }

    /// Number of currently tracked pending tickets.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Whether `txn` has been suspended after repeated approval denials (`APR-103`).
    #[must_use]
    pub fn is_tree_suspended(&self, txn: &Txn) -> bool {
        self.suspended_trees.contains(txn)
    }

    /// Explicitly lifts an `APR-103` suspension on `txn` and resets its accumulated
    /// denial counter after operator review, returning `true` if `txn` was suspended.
    pub fn unsuspend_tree(&mut self, txn: &Txn) -> bool {
        let was_suspended = self.suspended_trees.remove(txn);
        if was_suspended {
            self.tree_denials.remove(txn);
        }
        was_suspended
    }

    /// Published metrics for `group` (`APR-117`).
    #[must_use]
    pub fn group_metrics(&self, group: &GroupName) -> Option<&GroupMetrics> {
        self.group_metrics.get(group)
    }

    /// Prunes expired pending entries (`now >= entry.expires_at`), releasing
    /// per-tree and per-group slots even when callers fail to call [`Self::resolve`]
    /// (`CCA-035`), and returns the expired [`TicketId`]s.
    pub fn prune_expired(&mut self, now: UnixMillis) -> Vec<TicketId> {
        self.prune_expired_pending(now)
    }

    /// Evaluates capacity, duplicate suppression, and priority-lane shedding for `req`,
    /// binding the pending slot to `now + default_pending_ttl`.
    pub fn admit(&mut self, req: ApprovalRequest, now: UnixMillis) -> AdmissionOutcome {
        let expires_at = now.plus(self.default_pending_ttl);
        self.admit_with_expiry(req, expires_at, now)
    }

    /// Evaluates capacity, duplicate suppression, and priority-lane shedding for `req`,
    /// binding the pending slot's automatic expiry to `expires_at` (`CCA-035`).
    pub fn admit_with_expiry(
        &mut self,
        req: ApprovalRequest,
        expires_at: UnixMillis,
        now: UnixMillis,
    ) -> AdmissionOutcome {
        self.prune_denials(now);
        let _ = self.prune_expired_pending(now);

        if self.suspended_trees.contains(&req.txn) {
            return AdmissionOutcome::Refused {
                refusal: ThroughputRefusal::TreeSuspended,
                alerts: Vec::new(),
            };
        }

        // 1. Recent denial suppression (`APR-111`) runs before bothering any queue.
        if let Some(denied) = self.recent_denials.get(&req.request_key) {
            return AdmissionOutcome::SuppressedRecentDenial {
                denied_ticket_id: denied.ticket_id.clone(),
            };
        }

        // 2. Duplicate suppression (`APR-110`): join an identical pending ticket.
        if let Some(existing_id) = self.pending_by_request_key.get(&req.request_key) {
            return AdmissionOutcome::JoinedExisting {
                ticket_id: existing_id.clone(),
            };
        }

        // Prevent duplicate ticket_id collisions from silently overwriting an
        // active pending ticket and orphaning its `pending_by_request_key` entry.
        if self.pending.contains_key(&req.ticket_id) {
            return AdmissionOutcome::Refused {
                refusal: ThroughputRefusal::TreePendingCap,
                alerts: Vec::new(),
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

        // 4. Sliding 1-hour rate limits per agent, user, and team (`APR-104..106`).
        if self
            .agent_arrivals
            .get_mut(&req.agent)
            .is_some_and(|w| window_len(w, now, ONE_HOUR) >= self.limits.per_agent_hour)
        {
            return AdmissionOutcome::Refused {
                refusal: ThroughputRefusal::AgentHourlyRate,
                alerts: Vec::new(),
            };
        }
        if self
            .user_arrivals
            .get_mut(&req.sub)
            .is_some_and(|w| window_len(w, now, ONE_HOUR) >= self.limits.per_user_hour)
        {
            return AdmissionOutcome::Refused {
                refusal: ThroughputRefusal::UserHourlyRate,
                alerts: Vec::new(),
            };
        }
        if self
            .team_arrivals
            .get_mut(&req.team)
            .is_some_and(|w| window_len(w, now, ONE_HOUR) >= self.limits.per_team_hour)
        {
            return AdmissionOutcome::Refused {
                refusal: ThroughputRefusal::TeamHourlyRate,
                alerts: Vec::new(),
            };
        }

        // 5. Approver group queue cap & priority-lane eviction (`APR-107..109`).
        let mut shed_ticket: Option<TicketId> = None;
        if let Some(group) = &req.group {
            let metrics = self.group_metrics.entry(group.clone()).or_default();
            metrics.arrivals = metrics.arrivals.saturating_add(1);
            let grp_window = self.group_arrivals_window.entry(group.clone()).or_default();
            let _ = group_window_len(grp_window, now, ONE_HOUR);
            grp_window.push_back(GroupArrival {
                at: now,
                agent: req.agent.clone(),
                sub: req.sub.clone(),
            });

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
                        let _ = self.pending_by_request_key.remove(&victim.request_key);
                    }
                    let m = self.group_metrics.entry(group.clone()).or_default();
                    m.expired_or_shed_count = m.expired_or_shed_count.saturating_add(1);
                    shed_ticket = Some(victim_id);
                } else {
                    let m = self.group_metrics.entry(group.clone()).or_default();
                    m.expired_or_shed_count = m.expired_or_shed_count.saturating_add(1);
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

        // Commit arrival into sliding windows and pending table.
        self.agent_arrivals
            .entry(req.agent.clone())
            .or_default()
            .push_back(now);
        self.user_arrivals
            .entry(req.sub.clone())
            .or_default()
            .push_back(now);
        self.team_arrivals
            .entry(req.team)
            .or_default()
            .push_back(now);

        let ticket_id = req.ticket_id.clone();
        let group_opt = req.group.clone();
        let source_agent = req.agent.clone();
        let source_sub = req.sub.clone();
        let effective_expiry = if expires_at > now {
            expires_at
        } else {
            now.plus(Duration::from_secs(1))
        };

        self.pending_by_request_key
            .insert(req.request_key, ticket_id.clone());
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
                expires_at: effective_expiry,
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

    /// Evaluates admission for `req` and, whenever a lower-priority ticket is
    /// shed to make room, immediately voids that evicted [`crate::Ticket`] in
    /// `tickets` with [`crate::VoidReason::CapacityShed`] (`#92-M2`, `APR-108`)
    /// so shed tickets can never be signed or redeemed afterwards.
    pub fn admit_and_void_shed(
        &mut self,
        req: ApprovalRequest,
        tickets: &mut BTreeMap<TicketId, crate::Ticket>,
        now: UnixMillis,
    ) -> AdmissionOutcome {
        let outcome = self.admit(req, now);
        if let AdmissionOutcome::Admitted {
            shed_ticket: Some(ref victim_id),
            ..
        } = outcome
            && let Some(victim) = tickets.get_mut(victim_id)
            && victim.void(crate::VoidReason::CapacityShed).is_err()
        {
            // Ticket was already terminal (e.g., expired or denied concurrently); nothing more to void.
        }
        outcome
    }

    /// Records completion/expiry of a pending ticket, updating metrics, denial memory,
    /// tree suspension, and returning any triggered [`ApprovalPressureAlert`]s.
    ///
    /// When `kind` is [`ResolutionKind::Denied`] and the denial count for the ticket's
    /// delegation tree reaches `denials_to_suspend_tree`, any other pending entries
    /// belonging to that suspended tree are immediately removed from the governor's
    /// pending tables; callers holding live [`crate::Ticket`] instances should prefer
    /// [`Self::resolve_and_void_suspended`] (or follow up with
    /// [`Self::void_suspended_tree_tickets`]) so the tickets themselves are voided
    /// (`CCA-035`).
    pub fn resolve(
        &mut self,
        ticket_id: &TicketId,
        kind: ResolutionKind,
        now: UnixMillis,
    ) -> Vec<ApprovalPressureAlert> {
        let _ = self.prune_expired_pending(now);
        let Some(entry) = self.pending.remove(ticket_id) else {
            return Vec::new();
        };
        if self.pending_by_request_key.get(&entry.request_key) == Some(ticket_id) {
            let _ = self.pending_by_request_key.remove(&entry.request_key);
        }
        let latency_ms = u64::try_from(now.since(entry.created_at).as_millis()).unwrap_or(u64::MAX);

        match kind {
            ResolutionKind::Approved { fast_decision } => {
                if let Some(group) = &entry.group {
                    let m = self.group_metrics.entry(group.clone()).or_default();
                    m.decisions = m.decisions.saturating_add(1);
                    m.approved_count = m.approved_count.saturating_add(1);
                    m.total_decision_ms = m.total_decision_ms.saturating_add(latency_ms);
                    if fast_decision {
                        m.fast_decisions = m.fast_decisions.saturating_add(1);
                    }
                }
            }
            ResolutionKind::Denied => {
                self.recent_denials.insert(
                    entry.request_key,
                    DenialMemoryEntry {
                        ticket_id: entry.ticket_id,
                        denied_at: now,
                    },
                );
                let count = self.tree_denials.entry(entry.txn.clone()).or_insert(0);
                *count = count.saturating_add(1);
                if *count >= self.limits.denials_to_suspend_tree {
                    let txn = entry.txn;
                    self.suspended_trees.insert(txn.clone());
                    let _ = self.drain_pending_for_tree(&txn);
                }
                if let Some(group) = &entry.group {
                    let m = self.group_metrics.entry(group.clone()).or_default();
                    m.decisions = m.decisions.saturating_add(1);
                    m.total_decision_ms = m.total_decision_ms.saturating_add(latency_ms);
                }
            }
            ResolutionKind::Expired => {
                if let Some(group) = &entry.group {
                    let m = self.group_metrics.entry(group.clone()).or_default();
                    m.expired_or_shed_count = m.expired_or_shed_count.saturating_add(1);
                }
            }
            ResolutionKind::Voided => {}
        }

        match &entry.group {
            Some(group) => self.evaluate_group_pressure(group, &entry.agent, &entry.sub, now),
            None => Vec::new(),
        }
    }

    /// Resolves `ticket_id` and, if that resolution triggers tree suspension
    /// (`APR-103`), immediately voids every remaining non-terminal [`crate::Ticket`]
    /// belonging to the suspended delegation tree in `tickets` with
    /// [`crate::VoidReason::ExplicitlyVoided`] (`CCA-035`).
    ///
    /// Returns `(alerts, voided_ticket_ids)`.
    pub fn resolve_and_void_suspended(
        &mut self,
        ticket_id: &TicketId,
        kind: ResolutionKind,
        tickets: &mut BTreeMap<TicketId, crate::Ticket>,
        now: UnixMillis,
    ) -> (Vec<ApprovalPressureAlert>, Vec<TicketId>) {
        let txn = self
            .pending
            .get(ticket_id)
            .map(|e| e.txn.clone())
            .or_else(|| tickets.get(ticket_id).map(|t| t.subject().txn.clone()));
        let alerts = self.resolve(ticket_id, kind, now);
        let voided = match txn {
            Some(ref tree) if self.is_tree_suspended(tree) => {
                self.void_suspended_tree_tickets(tree, tickets)
            }
            _ => Vec::new(),
        };
        (alerts, voided)
    }

    /// Voids all remaining non-terminal [`crate::Ticket`] instances in `tickets`
    /// belonging to a suspended delegation tree `txn` using
    /// [`crate::VoidReason::ExplicitlyVoided`] and removes any residual governor
    /// pending entries for `txn` (`CCA-035`).
    pub fn void_suspended_tree_tickets(
        &mut self,
        txn: &Txn,
        tickets: &mut BTreeMap<TicketId, crate::Ticket>,
    ) -> Vec<TicketId> {
        let _ = self.drain_pending_for_tree(txn);
        let mut voided = Vec::new();
        for (id, ticket) in tickets.iter_mut() {
            if &ticket.subject().txn == txn
                && ticket.void(crate::VoidReason::ExplicitlyVoided).is_ok()
            {
                voided.push(id.clone());
            }
        }
        voided
    }

    fn drain_pending_for_tree(&mut self, txn: &Txn) -> Vec<TicketId> {
        let doomed: Vec<TicketId> = self
            .pending
            .iter()
            .filter(|(_, e)| &e.txn == txn)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &doomed {
            if let Some(removed) = self.pending.remove(id)
                && self.pending_by_request_key.get(&removed.request_key) == Some(id)
            {
                let _ = self.pending_by_request_key.remove(&removed.request_key);
            }
        }
        doomed
    }

    fn prune_expired_pending(&mut self, now: UnixMillis) -> Vec<TicketId> {
        let expired: Vec<TicketId> = self
            .pending
            .iter()
            .filter(|(_, e)| now >= e.expires_at)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired {
            if let Some(removed) = self.pending.remove(id) {
                if self.pending_by_request_key.get(&removed.request_key) == Some(id) {
                    let _ = self.pending_by_request_key.remove(&removed.request_key);
                }
                if let Some(group) = &removed.group {
                    let m = self.group_metrics.entry(group.clone()).or_default();
                    m.expired_or_shed_count = m.expired_or_shed_count.saturating_add(1);
                }
            }
        }
        expired
    }

    fn prune_denials(&mut self, now: UnixMillis) {
        let ttl = self.limits.denial_memory;
        self.recent_denials
            .retain(|_, d| now < d.denied_at || now.since(d.denied_at) < ttl);
    }

    fn evaluate_group_pressure(
        &mut self,
        group: &GroupName,
        fallback_agent: &SpiffeId,
        fallback_sub: &Subject,
        now: UnixMillis,
    ) -> Vec<ApprovalPressureAlert> {
        let mut alerts = Vec::new();

        // Compute the top arrival source from the group's sliding 1-hour arrival
        // window so group-wide alerts (`ArrivalBandExceeded`, `ExpiredOrShedShareHigh`)
        // attribute pressure to the dominant arrival source rather than a bystander
        // whose request happened to trigger the check (`CCA-034`).
        let (arrivals_in_hour, top_window_source) = match self.group_arrivals_window.get_mut(group)
        {
            Some(q) => {
                let len = group_window_len(q, now, ONE_HOUR);
                let top = top_arrival_source(q);
                (len, top)
            }
            None => (0, None),
        };
        let (attributed_agent, attributed_sub) =
            top_window_source.unwrap_or_else(|| (fallback_agent.clone(), fallback_sub.clone()));

        // 1. Hourly arrival band check (`APR-119`).
        if arrivals_in_hour > self.limits.group_hourly_arrival_band_max {
            alerts.push(ApprovalPressureAlert {
                group: group.clone(),
                kind: PressureKind::ArrivalBandExceeded,
                source_agent: attributed_agent.clone(),
                source_sub: attributed_sub.clone(),
            });
        }

        // 2. Expired or shed share check (`APR-120`).
        if let Some(m) = self.group_metrics.get(group) {
            let resolved_total = m.decisions.saturating_add(m.expired_or_shed_count);
            if resolved_total >= self.limits.expired_shed_min_resolved
                && m.expired_or_shed_count.saturating_mul(100)
                    >= resolved_total.saturating_mul(u64::from(self.limits.expired_shed_alert_pct))
            {
                alerts.push(ApprovalPressureAlert {
                    group: group.clone(),
                    kind: PressureKind::ExpiredOrShedShareHigh,
                    source_agent: attributed_agent,
                    source_sub: attributed_sub,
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

fn top_arrival_source(queue: &VecDeque<GroupArrival>) -> Option<(SpiffeId, Subject)> {
    let mut counts: BTreeMap<&SpiffeId, (usize, &Subject)> = BTreeMap::new();
    for arrival in queue {
        let slot = counts.entry(&arrival.agent).or_insert((0, &arrival.sub));
        slot.0 = slot.0.saturating_add(1);
    }
    counts
        .into_iter()
        .max_by_key(|(_, (cnt, _))| *cnt)
        .map(|(agent, (_, sub))| (agent.clone(), sub.clone()))
}

fn group_window_len(
    queue: &mut VecDeque<GroupArrival>,
    now: UnixMillis,
    window: Duration,
) -> usize {
    while let Some(front) = queue.front() {
        if now >= front.at && now.since(front.at) >= window {
            let _ = queue.pop_front();
        } else {
            break;
        }
    }
    queue.len()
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
