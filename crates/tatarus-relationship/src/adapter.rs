//! OpenFGA/ReBAC adapter enforcing strict 50 ms deadline (`DEP-126`),
//! fail-closed HTTP 503 on outage (`DEP-127`), read-only-only cache fallback
//! (`DEP-128`), 5-second cache TTL (`DEP-129`), optional per-route /
//! record-present gating (`ARCH-183`, `LIFE-051`), and the conjunction of user
//! relationship AND task-scope membership (`POL-010`, `POL-129`).

use std::collections::HashMap;
use std::ops::ControlFlow;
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
}

/// A store that several calls can ask at the same time, each through a handle
/// of its own, so that a question the store is slow to answer holds up no
/// other.
///
/// Every store whose port can be cloned is one. A clone must stand for the
/// same store and share its limit on questions in flight, as the clones of
/// `tatarus_relationship_openfga::OpenFgaStore` do.
pub trait RelationshipStoreHandles: Send + Sync {
    /// A handle for one call.
    fn handle(&self) -> Box<dyn RelationshipStorePort + '_>;
}

impl<S: RelationshipStorePort + Clone + Send + Sync> RelationshipStoreHandles for S {
    fn handle(&self) -> Box<dyn RelationshipStorePort + '_> {
        Box::new(self.clone())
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
    /// When the store last refused this key, on the adapter's own count of
    /// events ([`RelationshipAdapter::next_event`]). Zero if it never did.
    refused_at: u64,
}

/// A question that must go to the store. Asking it takes no part of the
/// adapter, so others can be asked and answered meanwhile.
pub(crate) struct Question<'a> {
    query: &'a RelationshipQuery<'a>,
    record: &'a RecordRef,
    key: CacheKey,
    /// When it was asked, on the adapter's own count of events.
    asked_at: u64,
}

/// What the store said, and how long the call really waited for it.
pub(crate) struct Answer {
    reply: Result<StoreCheckReply, StoreError>,
    waited: Duration,
}

impl Question<'_> {
    /// Asks the store, with the strict 50 ms deadline (`DEP-126`).
    pub(crate) fn ask(&self, store: &mut dyn RelationshipStorePort) -> Answer {
        let started = Instant::now();
        let reply = store.check(
            self.query.subject,
            self.query.relation,
            self.record,
            self.query.task_id,
            RELATIONSHIP_DEADLINE,
        );
        Answer {
            reply,
            waited: started.elapsed(),
        }
    }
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
    /// Counts the questions asked and the refusals received, in the order in
    /// which they happened.
    events: u64,
    /// The latest refusal of any key that is no longer in the cache. A "yes"
    /// asked for before it is not kept, whichever key it is for.
    forgotten_refusal: u64,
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
            events: 0,
            forgotten_refusal: 0,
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
    ///
    /// Takes the adapter exclusively while the store answers. Calls that share
    /// one use [`crate::SharedRelationshipAdapter`], which does not.
    pub fn evaluate(
        &mut self,
        query: &RelationshipQuery<'_>,
        store: &mut dyn RelationshipStorePort,
        now: UnixMillis,
    ) -> RelationshipOutcome {
        match self.open(query) {
            ControlFlow::Break(outcome) => outcome,
            ControlFlow::Continue(question) => {
                let answer = question.ask(store);
                self.close(question, answer, now, now)
            }
        }
    }

    /// Settles what can be settled without the store, or makes the question
    /// for it.
    pub(crate) fn open<'a>(
        &mut self,
        query: &'a RelationshipQuery<'a>,
    ) -> ControlFlow<RelationshipOutcome, Question<'a>> {
        // 0. If the adapter is bound to one `(tenant, store_id)`, reject mismatches fail-closed.
        if let Some((ref bound_tenant, ref bound_store)) = self.bound_scope
            && (query.tenant != bound_tenant || query.store_id != bound_store)
        {
            return ControlFlow::Break(RelationshipOutcome::Denied {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: RelationshipDenyReason::NoRelationshipAndOutsideTaskScope,
                record_in_task_scope: false,
            });
        }

        // 1. Bind `token_task_scope` consistently even on routes/calls that skip OpenFGA
        //    queries (`NTG-SWARM-027`).
        if let Some(scope) = query.token_task_scope {
            if scope.task_id() != query.task_id {
                return ControlFlow::Break(RelationshipOutcome::Denied {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: RelationshipDenyReason::RecordOutsideTaskScope,
                    record_in_task_scope: false,
                });
            }
            if let Some(record) = query.record
                && !scope.contains(record)
            {
                return ControlFlow::Break(RelationshipOutcome::Denied {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: RelationshipDenyReason::RecordOutsideTaskScope,
                    record_in_task_scope: false,
                });
            }
        }

        // 2. Optional per route (`ARCH-183`) and only when a record is named (`LIFE-051`).
        if !query.route_requires_check {
            return ControlFlow::Break(RelationshipOutcome::Skipped {
                record_in_task_scope: false,
            });
        }
        let Some(record) = query.record else {
            return ControlFlow::Break(RelationshipOutcome::Skipped {
                record_in_task_scope: false,
            });
        };

        let key = CacheKey {
            tenant: query.tenant.clone(),
            store_id: query.store_id.clone(),
            subject: query.subject.as_str().to_owned(),
            relation: query.relation.clone(),
            record: record.clone(),
            task_id: query.task_id.clone(),
        };
        ControlFlow::Continue(Question {
            query,
            record,
            key,
            asked_at: self.next_event(),
        })
    }

    /// Record a live answer at receipt. Check an outage fallback at lookup,
    /// after any wait to reacquire the cache lock (DEP-129).
    pub(crate) fn close(
        &mut self,
        question: Question<'_>,
        answer: Answer,
        answered_at: UnixMillis,
        now: UnixMillis,
    ) -> RelationshipOutcome {
        let Question {
            query,
            record,
            key,
            asked_at,
        } = question;
        // 3. Hold the answer to the 50 ms deadline (`DEP-126`), verifying BOTH
        //    wall-clock elapsed time and store-reported elapsed time (`TG-AUD-096`).
        let live_result = match answer.reply {
            Ok(reply) if reply.elapsed.max(answer.waited) <= RELATIONSHIP_DEADLINE => Ok(reply),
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
                    answered_at,
                    asked_at,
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

    /// Counts one more question or refusal. The count cannot realistically
    /// reach its end. If it did, new questions would tie with the last refusal
    /// and no longer be cached.
    fn next_event(&mut self) -> u64 {
        self.events = self.events.saturating_add(1);
        self.events
    }

    fn remove_cached_answer(&mut self, key: &CacheKey) {
        self.forgotten_refusal = self.next_event();
        if let Some(previous) = self.cache.remove(key) {
            self.fifo_order.remove(&previous.fifo_seq);
        }
    }

    /// Keeps the answer to a question asked at `asked_at`.
    ///
    /// Questions about one key can overlap, and the order in which their
    /// answers arrive does not say which of them the store gave last. So a
    /// refusal always counts, and a "yes" only if no refusal has arrived since
    /// it was asked for: an outage must not bring back a relationship that the
    /// store has said is gone (`CC-SWARM-021`).
    fn insert_cache(
        &mut self,
        key: CacheKey,
        user_has_relationship: bool,
        record_in_task_scope: bool,
        recorded_at: UnixMillis,
        asked_at: u64,
    ) {
        if self.max_entries == 0 {
            return;
        }
        let refused_at = if user_has_relationship && record_in_task_scope {
            let last_refusal = self
                .cache
                .get(&key)
                .map_or(self.forgotten_refusal, |entry| entry.refused_at);
            if asked_at <= last_refusal {
                return;
            }
            last_refusal
        } else {
            self.next_event()
        };
        if let Some(existing) = self.cache.get_mut(&key) {
            existing.user_has_relationship = user_has_relationship;
            existing.record_in_task_scope = record_in_task_scope;
            existing.recorded_at = recorded_at;
            existing.refused_at = refused_at;
            return;
        }
        if self.cache.len() >= self.max_entries
            && let Some((_, oldest_key)) = self.fifo_order.pop_first()
            && let Some(evicted) = self.cache.remove(&oldest_key)
        {
            self.forgotten_refusal = self.forgotten_refusal.max(evicted.refused_at);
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
                refused_at,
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
