//! Approval throughput limits (spec: *Human approval*, "Throughput").
//!
//! An approver who sees a hundred prompts an hour approves them all. These
//! limits keep the request rate within what people can actually review and
//! stop an agent from wearing approvers down:
//!
//! * at most 3 pending tickets per tree; repeated denials suspend the tree;
//! * at most 12 new tickets per hour per requesting agent and per user, and
//!   60 per team;
//! * at most 10 pending tickets per approver group; past that the lowest lane
//!   gives way (an incoming request in a higher lane sheds the lowest pending
//!   one; otherwise the incoming request is refused with 503 + Retry-After);
//! * an identical request joins the pending ticket; one identical to a
//!   request denied in the last 15 minutes is denied without asking again.

use std::collections::{HashMap, VecDeque};

use tatarus_crypto::Sha256Digest;

const HOUR_MS: u64 = 60 * 60 * 1000;

/// Queue lanes, lowest priority first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lane {
    /// Batch work nobody is waiting on.
    Batch,
    /// A person is waiting; a group approves.
    InteractiveGroup,
    /// A person is waiting and approves their own request.
    InteractivePersonal,
}

/// Configurable limits; [`Default`] is the specification's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThroughputLimits {
    /// Pending tickets per tree.
    pub per_tree_pending: usize,
    /// New tickets per hour per requesting agent.
    pub per_agent_hour: usize,
    /// New tickets per hour per user.
    pub per_user_hour: usize,
    /// New tickets per hour per team.
    pub per_team_hour: usize,
    /// Pending tickets per approver group.
    pub per_group_pending: usize,
    /// Window in which a denied request is denied again without asking.
    pub denial_memory_ms: u64,
    /// Denials in one tree that suspend it. The specification says
    /// "repeated denials"; 3 is this crate's default.
    pub suspend_after_denials: u32,
    /// Retry-After for a refused group-queue request.
    pub retry_after_ms: u64,
}

impl Default for ThroughputLimits {
    fn default() -> Self {
        Self {
            per_tree_pending: 3,
            per_agent_hour: 12,
            per_user_hour: 12,
            per_team_hour: 60,
            per_group_pending: 10,
            denial_memory_ms: 15 * 60 * 1000,
            suspend_after_denials: 3,
            retry_after_ms: 60_000,
        }
    }
}

/// One request for approval, keyed by verified identities only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// [`crate::ApprovalSubject::request_key`].
    pub request_key: Sha256Digest,
    /// Tree.
    pub txn: String,
    /// Requesting agent (current actor).
    pub agent: String,
    /// User.
    pub user: String,
    /// Team owning the route.
    pub team: String,
    /// Approver group, when a group approves.
    pub group: Option<String>,
    /// Lane.
    pub lane: Lane,
}

/// Why a request was refused before a ticket existed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The tree already has the maximum of pending tickets.
    TreePendingLimit,
    /// The tree was suspended after repeated denials.
    TreeSuspended,
    /// The agent's hourly allowance is used up.
    AgentRate,
    /// The user's hourly allowance is used up.
    UserRate,
    /// The team's hourly allowance is used up.
    TeamRate,
    /// The approver group's queue is full and this lane gives way.
    GroupQueueFull {
        /// Retry-After to send.
        retry_after_ms: u64,
    },
}

impl Refusal {
    /// HTTP status: rate and cap limits are 429, the shed group queue is a
    /// capacity outage (503 + Retry-After), a suspended tree is a refusal.
    #[must_use]
    pub fn http_status(self) -> u16 {
        match self {
            Self::TreePendingLimit | Self::AgentRate | Self::UserRate | Self::TeamRate => 429,
            Self::GroupQueueFull { .. } => 503,
            Self::TreeSuspended => 403,
        }
    }
}

/// Outcome of [`ThroughputGovernor::admit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// A new ticket may be registered. If `shed` names a ticket, the caller
    /// must void it and answer its requester 503 + Retry-After.
    Admitted {
        /// Lower-lane ticket shed to make room.
        shed: Option<String>,
    },
    /// An identical request is already pending; wait on that ticket.
    JoinPending {
        /// The pending ticket.
        ticket_id: String,
    },
    /// Identical to a request denied within the memory window.
    DeniedAsDuplicate,
    /// Refused by a limit.
    Refused(Refusal),
}

/// How a pending ticket ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// Approved (and redeemed or not).
    Approved,
    /// Denied by an approver.
    Denied,
    /// Ran out of time.
    Expired,
    /// Voided.
    Voided,
}

/// One ticket creation, kept for an hour for the rate limits.
#[derive(Debug, Clone)]
struct Created {
    at_ms: u64,
    agent: String,
    user: String,
    team: String,
}

#[derive(Debug, Clone)]
struct Pending {
    request: ApprovalRequest,
    created_at_ms: u64,
}

/// Tracks pending tickets and recent history for one tenant.
#[derive(Debug, Clone, Default)]
pub struct ThroughputGovernor {
    limits: ThroughputLimits,
    pending: HashMap<String, Pending>,
    created: VecDeque<Created>,
    denied: HashMap<Sha256Digest, u64>,
    tree_denials: HashMap<String, u32>,
}

impl ThroughputGovernor {
    /// A governor with the given limits.
    #[must_use]
    pub fn new(limits: ThroughputLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    fn prune(&mut self, now_ms: u64) {
        while self
            .created
            .front()
            .is_some_and(|c| now_ms.saturating_sub(c.at_ms) >= HOUR_MS)
        {
            self.created.pop_front();
        }
        let memory = self.limits.denial_memory_ms;
        self.denied
            .retain(|_, at| now_ms.saturating_sub(*at) < memory);
    }

    fn suspended(&self, txn: &str) -> bool {
        self.tree_denials
            .get(txn)
            .is_some_and(|n| *n >= self.limits.suspend_after_denials)
    }

    /// Decides whether `request` may open ticket `ticket_id`, and records it
    /// if so.
    pub fn admit(&mut self, request: &ApprovalRequest, ticket_id: &str, now_ms: u64) -> Admission {
        self.prune(now_ms);
        if self.suspended(&request.txn) {
            return Admission::Refused(Refusal::TreeSuspended);
        }
        if let Some((id, _)) = self
            .pending
            .iter()
            .find(|(_, p)| p.request.request_key == request.request_key)
        {
            return Admission::JoinPending {
                ticket_id: id.clone(),
            };
        }
        if self.denied.contains_key(&request.request_key) {
            return Admission::DeniedAsDuplicate;
        }
        let in_tree = self
            .pending
            .values()
            .filter(|p| p.request.txn == request.txn)
            .count();
        if in_tree >= self.limits.per_tree_pending {
            return Admission::Refused(Refusal::TreePendingLimit);
        }
        let count = |f: &dyn Fn(&Created) -> bool| self.created.iter().filter(|c| f(c)).count();
        if count(&|c| c.agent == request.agent) >= self.limits.per_agent_hour {
            return Admission::Refused(Refusal::AgentRate);
        }
        if count(&|c| c.user == request.user) >= self.limits.per_user_hour {
            return Admission::Refused(Refusal::UserRate);
        }
        if count(&|c| c.team == request.team) >= self.limits.per_team_hour {
            return Admission::Refused(Refusal::TeamRate);
        }
        let mut shed = None;
        if let Some(group) = &request.group {
            let in_group: Vec<(&String, &Pending)> = self
                .pending
                .iter()
                .filter(|(_, p)| p.request.group.as_ref() == Some(group))
                .collect();
            if in_group.len() >= self.limits.per_group_pending {
                // Lowest lane, and the newest within it, gives way first.
                let victim = in_group
                    .iter()
                    .min_by(|a, b| {
                        a.1.request
                            .lane
                            .cmp(&b.1.request.lane)
                            .then(b.1.created_at_ms.cmp(&a.1.created_at_ms))
                    })
                    .map(|(id, p)| ((*id).clone(), p.request.lane));
                match victim {
                    Some((id, lane)) if request.lane > lane => shed = Some(id),
                    _ => {
                        return Admission::Refused(Refusal::GroupQueueFull {
                            retry_after_ms: self.limits.retry_after_ms,
                        });
                    }
                }
            }
        }
        if let Some(id) = &shed {
            self.pending.remove(id);
        }
        self.pending.insert(
            ticket_id.to_owned(),
            Pending {
                request: request.clone(),
                created_at_ms: now_ms,
            },
        );
        self.created.push_back(Created {
            at_ms: now_ms,
            agent: request.agent.clone(),
            user: request.user.clone(),
            team: request.team.clone(),
        });
        Admission::Admitted { shed }
    }

    /// Records how a pending ticket ended.
    pub fn resolve(&mut self, ticket_id: &str, resolution: Resolution, now_ms: u64) {
        let Some(p) = self.pending.remove(ticket_id) else {
            return;
        };
        if resolution == Resolution::Denied {
            self.denied.insert(p.request.request_key, now_ms);
            let n = self.tree_denials.entry(p.request.txn).or_insert(0);
            *n = n.saturating_add(1);
        }
    }

    /// Whether a tree is suspended.
    #[must_use]
    pub fn is_suspended(&self, txn: &str) -> bool {
        self.suspended(txn)
    }

    /// Pending tickets.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
}
