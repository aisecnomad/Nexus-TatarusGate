//! OpenFGA/ReBAC adapter enforcing strict 50 ms deadline (`DEP-126`),
//! fail-closed HTTP 503 on outage (`DEP-127`), read-only-only cache fallback
//! (`DEP-128`), 5-second cache TTL (`DEP-129`), optional per-route /
//! record-present gating (`ARCH-183`, `LIFE-051`), and the conjunction of user
//! relationship AND task-scope membership (`POL-010`, `POL-129`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tatarus_core::{Effect, Namespace, Reason, Subject, UnixMillis};
use thiserror::Error;

use crate::types::{RecordRef, Relation, StoreId, TaskId, TaskScope};

/// Fixed deadline for every OpenFGA relationship-store query (`DEP-126`): 50 ms.
pub const RELATIONSHIP_DEADLINE: Duration = Duration::from_millis(50);

/// Maximum lifetime of a cached relationship answer during an outage
/// (`DEP-129`): 5 seconds.
pub const MAX_CACHE_TTL: Duration = Duration::from_secs(5);

/// Maximum number of entries retained in the read-only fallback cache
/// (bounded-memory DoS protection).
pub const MAX_CACHE_ENTRIES: usize = 16_384;

/// Default `Retry-After` delay (seconds) returned with HTTP 503 when the
/// relationship store is down or misses its 50 ms deadline (`DEP-127`).
pub const DEFAULT_RETRY_AFTER_SECS: u32 = 5;

/// Input to a Gate 5 relationship and task-scope check (`LIFE-051`, `POL-010`, `POL-129`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationshipQuery<'a> {
    /// Tenant namespace owning this authorization request (isolates cache keys).
    pub tenant: &'a Namespace,
    /// OpenFGA store identifier owning this authorization tuple store (isolates cache keys).
    pub store_id: &'a StoreId,
    /// Whether the active route requires a relationship check (`ARCH-183`).
    pub route_requires_check: bool,
    /// Authenticated user or service subject.
    pub subject: &'a Subject,
    /// Required relationship between `subject` and `record` (e.g. `viewer`, `editor`).
    pub relation: &'a Relation,
    /// Record named in the tool call arguments, if any (`LIFE-051`).
    pub record: Option<&'a RecordRef>,
    /// Active task identifier (`POL-129`).
    pub task_id: &'a TaskId,
    /// Optional token-carried narrowed [`TaskScope`] to intersect locally (`POL-128`).
    pub token_task_scope: Option<&'a TaskScope>,
    /// Tool effect from the signed Registry (`DEP-128`: cache fallback ONLY for `ReadOnly`).
    pub tool_effect: Effect,
}

/// Raw boolean answer returned by an OpenFGA store implementation (`POL-129`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreCheckReply {
    /// Whether `subject` has `relation` to `record`.
    pub user_has_relationship: bool,
    /// Whether `record` is a member of `task_id`'s record set in OpenFGA.
    pub record_in_task_scope: bool,
    /// Measured query duration (`DEP-126`: must be `<= 50 ms`).
    pub elapsed: Duration,
}

/// Failure reported by the external OpenFGA store client (`DEP-126`, `DEP-127`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StoreError {
    /// OpenFGA unreachable or returned 5xx / transport error.
    #[error("relationship store unavailable")]
    Unavailable,
    /// OpenFGA exceeded the 50 ms deadline (`DEP-126`).
    #[error("relationship store exceeded 50 ms deadline")]
    Timeout,
    /// OpenFGA returned an unparseable or invalid response.
    #[error("relationship store returned malformed response")]
    MalformedReply,
    /// Graph traversal hit cycle/depth/node limits (fail closed).
    #[error("relationship graph traversal limit exceeded")]
    TraversalLimitExceeded,
}

/// Port implemented by the OpenFGA HTTP/gRPC client (`ARCH-182`).
pub trait RelationshipStorePort {
    /// Evaluates BOTH `(subject, relation, record)` and `(task_id, contains, record)`
    /// against OpenFGA within `deadline` (`DEP-126`, `POL-129`).
    ///
    /// # Errors
    /// Returns [`StoreError`] when the store is unavailable, late, or fails.
    fn check(
        &mut self,
        subject: &Subject,
        relation: &Relation,
        record: &RecordRef,
        task_id: &TaskId,
        deadline: Duration,
    ) -> Result<StoreCheckReply, StoreError>;

    /// Store this port will actually query (`RS5`).
    ///
    /// Production adapters return the store id fixed in their contract.
    /// `None` means the port does not attest one, so a mis-paired adapter
    /// cannot be told from the right one. In-memory and scripted doubles
    /// may return `None`. A port that talks to a remote store must not.
    fn attested_store_id(&self) -> Option<&StoreId> {
        None
    }
}

/// Why a Gate 5 relationship check denied a call (`POL-010`, `POL-129`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationshipDenyReason {
    /// User has no relationship to the named record.
    NoUserRelationship,
    /// User has a relationship, but the record is outside the task's record set.
    RecordOutsideTaskScope,
    /// Neither user relationship nor task-scope membership holds.
    NoRelationshipAndOutsideTaskScope,
}

/// Structured HTTP 503 outage returned when OpenFGA is down or late and no
/// valid read-only cache entry may be used (`DEP-127`, `DEP-128`, `DEP-129`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationshipOutage {
    /// Always HTTP `503`.
    pub http_status: u16,
    /// `Retry-After` header value in seconds (`>= 1`).
    pub retry_after_secs: u32,
    /// Standard refusal reason (`Reason::DependencyUnavailable`).
    pub reason: Reason,
    /// Underlying store failure.
    pub detail: StoreError,
}

/// Result of Gate 5 relationship and task-scope evaluation (`ARCH-181`,
/// `ARCH-183`, `LIFE-051`, `POL-010`, `POL-129`, `DEP-126..129`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelationshipOutcome {
    /// Route does not require a check or call named no record (`ARCH-183`, `LIFE-051`):
    /// zero queries were sent to OpenFGA.
    Skipped {
        /// Always `false`: no record membership was verified against OpenFGA (`NTG-SWARM-027`).
        record_in_task_scope: bool,
    },
    /// Both user-to-record relationship and task-scope membership hold (`POL-129`).
    Allowed {
        /// Value to populate `context.record_in_task_scope` (`POL-130`).
        record_in_task_scope: bool,
        /// Whether this answer came from the bounded read-only outage cache (`DEP-128`).
        served_from_cache: bool,
    },
    /// Relationship check explicitly failed (`403 PolicyDenied`).
    Denied {
        /// Always HTTP `403`.
        http_status: u16,
        /// Standard refusal reason (`Reason::PolicyDenied`).
        reason: Reason,
        /// Specific missing condition (`POL-129`).
        detail: RelationshipDenyReason,
        /// Always `false` on `Denied` (`TG-AUD-025`): denied records never leak into task scope.
        record_in_task_scope: bool,
    },
    /// OpenFGA down/late and cache cannot be used (`503 DependencyUnavailable` + `Retry-After`).
    Outage(RelationshipOutage),
}

impl RelationshipOutcome {
    /// Returns `true` only when the outcome allowed access to a verified in-scope record.
    /// Always `false` for `Skipped`, `Denied`, and `Outage`.
    #[must_use]
    pub const fn record_in_task_scope(&self) -> bool {
        match self {
            Self::Allowed {
                record_in_task_scope,
                ..
            } => *record_in_task_scope,
            Self::Skipped { .. } | Self::Denied { .. } | Self::Outage(_) => false,
        }
    }
}

/// Cache key scoping cached entries strictly to
/// `(tenant, store_id, subject, relation, record, task_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    tenant: Namespace,
    store_id: StoreId,
    subject: String,
    relation: Relation,
    record: RecordRef,
    task_id: TaskId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CacheEntry {
    user_has_relationship: bool,
    record_in_task_scope: bool,
    recorded_at: UnixMillis,
    fifo_seq: u64,
}

/// Fail-closed OpenFGA relationship adapter with bounded 5-second read-only
/// outage cache (`DEP-126..129`, `POL-010`, `POL-129`, `LIFE-051`).
#[derive(Debug, Clone)]
pub struct RelationshipAdapter {
    cache_ttl: Duration,
    max_entries: usize,
    bound_scope: Option<(Namespace, StoreId)>,
    cache: HashMap<Arc<CacheKey>, CacheEntry>,
    fifo_order: std::collections::BTreeMap<u64, Arc<CacheKey>>,
    next_fifo_seq: u64,
}

impl Default for RelationshipAdapter {
    fn default() -> Self {
        Self::new(MAX_CACHE_TTL, MAX_CACHE_ENTRIES)
    }
}

impl RelationshipAdapter {
    /// Creates an adapter whose read-only cache TTL is clamped to at most
    /// [`MAX_CACHE_TTL`] (5 seconds per `DEP-129`).
    #[must_use]
    pub fn new(cache_ttl: Duration, max_entries: usize) -> Self {
        Self {
            cache_ttl: cache_ttl.min(MAX_CACHE_TTL),
            max_entries: max_entries.min(MAX_CACHE_ENTRIES),
            bound_scope: None,
            cache: HashMap::new(),
            fifo_order: std::collections::BTreeMap::new(),
            next_fifo_seq: 0,
        }
    }

    /// Binds this adapter strictly to a single `(tenant, store_id)` pair; any
    /// query for another tenant or store fails closed with `403 PolicyDenied`
    /// without querying OpenFGA or touching the cache.
    #[must_use]
    pub fn bind_scope(mut self, tenant: Namespace, store_id: StoreId) -> Self {
        self.bound_scope = Some((tenant, store_id));
        self
    }

    /// Configured cache TTL (never exceeds 5 seconds per `DEP-129`).
    #[must_use]
    pub const fn cache_ttl(&self) -> Duration {
        self.cache_ttl
    }

    /// Number of currently cached entries.
    #[must_use]
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// Runs Gate 5 relationship and task-scope verification at explicit
    /// timestamp `now` (`ARCH-181..183`, `LIFE-051`, `POL-010`, `POL-129`,
    /// `DEP-126..129`).
    pub fn evaluate(
        &mut self,
        query: &RelationshipQuery<'_>,
        store: &mut dyn RelationshipStorePort,
        now: UnixMillis,
    ) -> RelationshipOutcome {
        // 0. If the adapter is bound to one `(tenant, store_id)`, reject mismatches fail-closed.
        if let Some((ref bound_tenant, ref bound_store)) = self.bound_scope
            && (query.tenant != bound_tenant || query.store_id != bound_store)
        {
            return RelationshipOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: RelationshipDenyReason::NoRelationshipAndOutsideTaskScope,
                record_in_task_scope: false,
            };
        }

        // 1. Bind `token_task_scope` consistently even on routes/calls that skip OpenFGA
        //    queries (`NTG-SWARM-027`).
        if let Some(scope) = query.token_task_scope {
            if scope.task_id() != query.task_id {
                return RelationshipOutcome::Denied {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: RelationshipDenyReason::RecordOutsideTaskScope,
                    record_in_task_scope: false,
                };
            }
            if let Some(record) = query.record
                && !scope.contains(record)
            {
                return RelationshipOutcome::Denied {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: RelationshipDenyReason::RecordOutsideTaskScope,
                    record_in_task_scope: false,
                };
            }
        }

        // 2. Optional per route (`ARCH-183`) and only when a record is named (`LIFE-051`).
        if !query.route_requires_check {
            return RelationshipOutcome::Skipped {
                record_in_task_scope: false,
            };
        }
        let Some(record) = query.record else {
            return RelationshipOutcome::Skipped {
                record_in_task_scope: false,
            };
        };

        let key = CacheKey {
            tenant: query.tenant.clone(),
            store_id: query.store_id.clone(),
            subject: query.subject.as_str().to_owned(),
            relation: query.relation.clone(),
            record: record.clone(),
            task_id: query.task_id.clone(),
        };

        // The query names a store. A port that attests a different one would
        // answer for that other store (`RS5`). Refuse before `check`, so the
        // foreign store is never asked and a cached allow is never served
        // in its place. A port that attests nothing is unchanged.
        if let Some(attested) = store.attested_store_id()
            && attested != query.store_id
        {
            return RelationshipOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: RelationshipDenyReason::NoRelationshipAndOutsideTaskScope,
                record_in_task_scope: false,
            };
        }

        // 3. Query OpenFGA with strict 50 ms deadline (`DEP-126`), verifying BOTH
        //    wall-clock elapsed time and store-reported elapsed time (`TG-AUD-096`).
        let started = Instant::now();
        let store_reply = store.check(
            query.subject,
            query.relation,
            record,
            query.task_id,
            RELATIONSHIP_DEADLINE,
        );
        let wall_elapsed = started.elapsed();
        let live_result = match store_reply {
            Ok(reply) if reply.elapsed.max(wall_elapsed) <= RELATIONSHIP_DEADLINE => Ok(reply),
            Ok(late_reply) => {
                // `CC-SWARM-021`: Even when a store answer arrives past the 50 ms
                // deadline, an authoritative NEGATIVE answer (revoked relationship
                // or record removed from task scope) MUST evict any stale cached
                // allow and fail closed immediately rather than serving the cache.
                let in_scope = effective_task_scope(
                    late_reply.record_in_task_scope,
                    query.task_id,
                    query.token_task_scope,
                    record,
                );
                if !late_reply.user_has_relationship || !in_scope {
                    self.remove_cached_answer(&key);
                    return decide_conjunction(late_reply.user_has_relationship, in_scope, false);
                }
                Err(StoreError::Timeout)
            }
            Err(err) => Err(err),
        };

        match live_result {
            Ok(reply) => {
                self.insert_cache(
                    key,
                    reply.user_has_relationship,
                    reply.record_in_task_scope,
                    now,
                );
                decide_conjunction(
                    reply.user_has_relationship,
                    effective_task_scope(
                        reply.record_in_task_scope,
                        query.task_id,
                        query.token_task_scope,
                        record,
                    ),
                    false,
                )
            }
            Err(store_err) => {
                // A malformed or incomplete decision can carry an explicit
                // negative for one question. A later outage must not revive
                // an earlier affirmative for this query.
                if matches!(
                    store_err,
                    StoreError::MalformedReply | StoreError::TraversalLimitExceeded
                ) {
                    self.remove_cached_answer(&key);
                }
                // 4. Outage/timeout fallback: ONLY for `Effect::ReadOnly` (`DEP-128`)
                //    AND ONLY while entry age <= 5 s (`DEP-129`) with non-zero TTL.
                if query.tool_effect == Effect::ReadOnly
                    && !self.cache_ttl.is_zero()
                    && matches!(store_err, StoreError::Unavailable | StoreError::Timeout)
                    && let Some(entry) = self.cache.get(&key).copied()
                {
                    let age = now.since(entry.recorded_at);
                    if age <= self.cache_ttl && now.0 >= entry.recorded_at.0 {
                        return decide_conjunction(
                            entry.user_has_relationship,
                            effective_task_scope(
                                entry.record_in_task_scope,
                                query.task_id,
                                query.token_task_scope,
                                record,
                            ),
                            true,
                        );
                    }
                }

                // Fail closed with HTTP 503 + Retry-After (`DEP-127`, `POL-018`).
                RelationshipOutcome::Outage(RelationshipOutage {
                    http_status: 503,
                    retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
                    reason: Reason::DependencyUnavailable,
                    detail: store_err,
                })
            }
        }
    }

    fn remove_cached_answer(&mut self, key: &CacheKey) {
        if let Some(previous) = self.cache.remove(key) {
            self.fifo_order.remove(&previous.fifo_seq);
        }
    }

    fn insert_cache(
        &mut self,
        key: CacheKey,
        user_has_relationship: bool,
        record_in_task_scope: bool,
        recorded_at: UnixMillis,
    ) {
        if self.max_entries == 0 {
            return;
        }
        if let Some(existing) = self.cache.get_mut(&key) {
            existing.user_has_relationship = user_has_relationship;
            existing.record_in_task_scope = record_in_task_scope;
            existing.recorded_at = recorded_at;
            return;
        }
        if self.cache.len() >= self.max_entries
            && let Some((_, oldest_key)) = self.fifo_order.pop_first()
        {
            self.cache.remove(&oldest_key);
        }
        let seq = self.next_fifo_seq;
        self.next_fifo_seq = self.next_fifo_seq.saturating_add(1);
        let shared_key = Arc::new(key);
        self.fifo_order.insert(seq, Arc::clone(&shared_key));
        self.cache.insert(
            shared_key,
            CacheEntry {
                user_has_relationship,
                record_in_task_scope,
                recorded_at,
                fifo_seq: seq,
            },
        );
    }
}

/// Intersects the OpenFGA task-scope result with any token-carried narrowed
/// [`TaskScope`] so a narrower downstream hop is always honored (`POL-128`).
fn effective_task_scope(
    store_in_scope: bool,
    task_id: &TaskId,
    token_scope: Option<&TaskScope>,
    record: &RecordRef,
) -> bool {
    match token_scope {
        Some(scope) => store_in_scope && scope.task_id() == task_id && scope.contains(record),
        None => store_in_scope,
    }
}

fn decide_conjunction(
    user_has_relationship: bool,
    record_in_task_scope: bool,
    served_from_cache: bool,
) -> RelationshipOutcome {
    match (user_has_relationship, record_in_task_scope) {
        (true, true) => RelationshipOutcome::Allowed {
            record_in_task_scope: true,
            served_from_cache,
        },
        (true, false) => RelationshipOutcome::Denied {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: RelationshipDenyReason::RecordOutsideTaskScope,
            record_in_task_scope: false,
        },
        (false, true) => RelationshipOutcome::Denied {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: RelationshipDenyReason::NoUserRelationship,
            record_in_task_scope: false,
        },
        (false, false) => RelationshipOutcome::Denied {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: RelationshipDenyReason::NoRelationshipAndOutsideTaskScope,
            record_in_task_scope: false,
        },
    }
}
