//! Fail-closed, monotonic live-taint source for the gateway and Token Service
//! (`DEL-068`, `INV-10`, `RMP-092`).
//!
//! Callers never derive taint from HTTP headers, model outputs, or token
//! claims. A [`MonotonicTaintCache`] accepts only [`Snapshot`] values produced
//! by the primary-only PostgreSQL [`Authority`], refuses revision rollbacks
//! and flag downgrades, bounds observation age to at most [`CALL_DEADLINE`],
//! and fails closed to [`TaintView::Unknown`] whenever an observation is
//! absent, stale, pending, subject to backward clock skew, or behind a
//! poisoned lock.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::RwLock;
use std::time::Duration;

use tatarus_core::{Namespace, TaintFlags, TaintView, Txn, UnixMillis};

use super::{Authority, CALL_DEADLINE, Scope, Snapshot, Unavailable};

/// Maximum number of active `(tenant, tree)` taint observations retained in
/// one [`MonotonicTaintCache`].
pub const MAX_CACHED_TREES: usize = 65_536;

/// Default freshness ceiling for cached live-taint observations.
pub const DEFAULT_TAINT_CACHE_MAX_AGE: Duration = CALL_DEADLINE;

/// Fail-closed read port for a delegation tree's current taint state.
///
/// Implementations **must** return [`TaintView::Unknown`] whenever taint
/// evidence is unavailable, stale, unresolved, cross-tenant, or uncertain.
/// Neither the Engine nor the Token Service ever downgrades
/// [`TaintView::Unknown`] to clean.
pub trait TaintSource: Send + Sync {
    /// Returns the authoritative taint view for `(tenant, tree)` as of `now`.
    ///
    /// Both `tenant` and `tree` must come from cryptographically verified
    /// workload and token identities — never from caller-supplied headers or
    /// unverified body fields.
    fn taint_view(&self, tenant: &Namespace, tree: &Txn, now: UnixMillis) -> TaintView;
}

/// Default fail-closed [`TaintSource`] that always reports
/// [`TaintView::Unknown`].
#[derive(Debug, Clone, Copy, Default)]
pub struct UnknownTaintSource;

impl TaintSource for UnknownTaintSource {
    fn taint_view(&self, _tenant: &Namespace, _tree: &Txn, _now: UnixMillis) -> TaintView {
        TaintView::Unknown
    }
}

/// Why a [`MonotonicTaintCache`] rejected a configuration or observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TaintCacheError {
    /// `max_age` was zero or exceeded [`CALL_DEADLINE`].
    #[error("taint observation max_age must be between 1 ns and CALL_DEADLINE")]
    InvalidMaxAge,
    /// `capacity` was zero or exceeded [`MAX_CACHED_TREES`].
    #[error("taint cache capacity must be between 1 and MAX_CACHED_TREES")]
    InvalidCapacity,
    /// The snapshot carried a revision below 1.
    #[error("taint snapshot revision must be at least 1")]
    InvalidRevision,
    /// The snapshot's `(tenant, tree)` did not match the requested scope.
    #[error("taint snapshot scope did not match the requested (tenant, tree)")]
    ScopeMismatch,
    /// The snapshot's revision was older than the revision already recorded
    /// for this `(tenant, tree)`.
    #[error("taint snapshot revision regressed below the recorded monotonic minimum")]
    RevisionRollback,
    /// The snapshot attempted to clear a taint flag that was already set for
    /// this `(tenant, tree)`.
    #[error("taint snapshot attempted to downgrade previously observed taint flags")]
    TaintDowngrade,
    /// The observation timestamp was earlier than the timestamp already
    /// recorded for this `(tenant, tree)`.
    #[error("taint observation clock moved backward relative to the recorded observation")]
    ClockRollback,
    /// The cache's internal lock was poisoned by a prior panic.
    #[error("taint cache lock poisoned; failing closed")]
    LockPoisoned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CachedObservation {
    minimum_revision: i64,
    flags: TaintFlags,
    pending: bool,
    observed_at: UnixMillis,
}

impl CachedObservation {
    fn is_expired_at(&self, now: UnixMillis, max_age: Duration) -> bool {
        now < self.observed_at || now.since(self.observed_at) > max_age
    }

    fn is_tainted(&self) -> bool {
        self.flags.untrusted_content || self.flags.sensitive_data
    }

    fn view_at(&self, now: UnixMillis, max_age: Duration) -> TaintView {
        if self.pending || self.is_expired_at(now, max_age) {
            TaintView::Unknown
        } else {
            TaintView::Known(self.flags)
        }
    }
}

/// Bounded, monotonic, fail-closed cache of verified [`Snapshot`] observations
/// produced by [`Authority`].
///
/// Security invariants:
/// - **No downgrade:** while a `(tenant, tree)` entry is cached, any observation
///   that clears a recorded `untrusted_content` or `sensitive_data` flag is rejected
///   with [`TaintCacheError::TaintDowngrade`].
/// - **Monotonic revisions:** any observation with a lower revision than the
///   recorded minimum is rejected with [`TaintCacheError::RevisionRollback`].
/// - **Bounded freshness:** observations older than `max_age` (capped at
///   [`CALL_DEADLINE`]) or ahead of `now` (backward clock skew) resolve to
///   [`TaintView::Unknown`].
/// - **Pending reads fail closed:** a snapshot with unresolved in-flight reads
///   resolves to [`TaintView::Unknown`].
/// - **Bounded memory:** at most `capacity` (`<= MAX_CACHED_TREES`) entries
///   are kept. Among untainted entries, evict expired ones first, then the oldest.
///   If every entry is tainted, the oldest can be evicted only when the
///   incoming observation is more than `TREE_MAX_TTL` plus five minutes
///   newer than that entry's latest observation. Otherwise the new tree
///   stays uncached. Both uncached and evicted trees resolve to
///   [`TaintView::Unknown`] until a new observation is cached.
pub struct MonotonicTaintCache {
    max_age: Duration,
    capacity: usize,
    entries: RwLock<BTreeMap<(Namespace, Txn), CachedObservation>>,
}

impl fmt::Debug for MonotonicTaintCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonotonicTaintCache")
            .field("max_age", &self.max_age)
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl MonotonicTaintCache {
    /// Creates a new cache with the given freshness ceiling and entry cap.
    ///
    /// # Errors
    /// Returns [`TaintCacheError::InvalidMaxAge`] if `max_age` is zero or
    /// exceeds [`CALL_DEADLINE`], or [`TaintCacheError::InvalidCapacity`] if
    /// `capacity` is zero or exceeds [`MAX_CACHED_TREES`].
    pub fn new(max_age: Duration, capacity: usize) -> Result<Self, TaintCacheError> {
        if max_age.is_zero() || max_age > CALL_DEADLINE {
            return Err(TaintCacheError::InvalidMaxAge);
        }
        if capacity == 0 || capacity > MAX_CACHED_TREES {
            return Err(TaintCacheError::InvalidCapacity);
        }
        Ok(Self {
            max_age,
            capacity,
            entries: RwLock::new(BTreeMap::new()),
        })
    }

    /// Creates a cache with [`DEFAULT_TAINT_CACHE_MAX_AGE`] and
    /// [`MAX_CACHED_TREES`].
    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            max_age: DEFAULT_TAINT_CACHE_MAX_AGE,
            capacity: MAX_CACHED_TREES,
            entries: RwLock::new(BTreeMap::new()),
        }
    }

    /// The configured maximum age of an observation before it fails closed to
    /// [`TaintView::Unknown`].
    #[must_use]
    pub const fn max_age(&self) -> Duration {
        self.max_age
    }

    /// The configured maximum number of cached `(tenant, tree)` observations.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Records a verified [`Snapshot`] obtained from [`Authority`] at
    /// `observed_at`.
    ///
    /// # Errors
    /// Returns [`TaintCacheError`] if the revision is `< 1`, regresses below
    /// the previously recorded revision, attempts to clear a previously set
    /// taint flag, carries a timestamp earlier than the previous observation,
    /// or encounters a poisoned lock.
    pub fn record(
        &self,
        snapshot: &Snapshot,
        observed_at: UnixMillis,
    ) -> Result<(), TaintCacheError> {
        if snapshot.scope.minimum < 1 {
            return Err(TaintCacheError::InvalidRevision);
        }
        let key = (snapshot.scope.tenant.clone(), snapshot.scope.tree.clone());
        let incoming = snapshot.exposure.flags;
        let mut map = self
            .entries
            .write()
            .map_err(|_| TaintCacheError::LockPoisoned)?;

        if let Some(existing) = map.get(&key) {
            if snapshot.scope.minimum < existing.minimum_revision {
                return Err(TaintCacheError::RevisionRollback);
            }
            if (existing.flags.untrusted_content && !incoming.untrusted_content)
                || (existing.flags.sensitive_data && !incoming.sensitive_data)
            {
                return Err(TaintCacheError::TaintDowngrade);
            }
            if observed_at < existing.observed_at {
                return Err(TaintCacheError::ClockRollback);
            }
            let merged_flags = TaintFlags {
                untrusted_content: existing.flags.untrusted_content || incoming.untrusted_content,
                sensitive_data: existing.flags.sensitive_data || incoming.sensitive_data,
            };
            map.insert(
                key,
                CachedObservation {
                    minimum_revision: snapshot.scope.minimum,
                    flags: merged_flags,
                    pending: snapshot.pending,
                    observed_at,
                },
            );
            return Ok(());
        }

        if map.len() >= self.capacity {
            // Prefer evicting clean entries (expired first, then oldest) so
            // active taint floors are never dropped. Only if every cached
            // slot is tainted may an entry older than `TREE_MAX_TTL + 5m`
            // (well past the maximum legal lifetime of any delegation tree)
            // be reclaimed, preventing permanent cross-tenant cache wedging
            // without risking taint-floor loss on any live tree.
            const TAINT_RETENTION: Duration = Duration::from_secs(
                tatarus_core::limits::delegation::TREE_MAX_TTL
                    .as_secs()
                    .saturating_add(5 * 60),
            );
            let victim = map
                .iter()
                .filter(|(_, obs)| !obs.is_tainted())
                .min_by_key(|(_, obs)| {
                    (
                        !obs.is_expired_at(observed_at, self.max_age),
                        obs.observed_at,
                    )
                })
                .or_else(|| {
                    map.iter()
                        .filter(|(_, obs)| {
                            observed_at >= obs.observed_at
                                && observed_at.since(obs.observed_at) > TAINT_RETENTION
                        })
                        .min_by_key(|(_, obs)| obs.observed_at)
                })
                .map(|(k, _)| k.clone());
            match victim {
                Some(victim) => {
                    map.remove(&victim);
                }
                None => return Ok(()),
            }
        }

        map.insert(
            key,
            CachedObservation {
                minimum_revision: snapshot.scope.minimum,
                flags: incoming,
                pending: snapshot.pending,
                observed_at,
            },
        );
        Ok(())
    }

    /// Validates that `snapshot` matches `expected` `(tenant, tree)` scope
    /// before recording it monotonically at `observed_at`.
    ///
    /// # Errors
    /// Returns [`TaintCacheError::ScopeMismatch`] if `snapshot.scope.tenant` or
    /// `snapshot.scope.tree` differs from `expected`, [`TaintCacheError::RevisionRollback`]
    /// for a revision below the trusted minimum, or any error from [`Self::record`].
    pub fn record_for_scope(
        &self,
        expected: &Scope,
        snapshot: &Snapshot,
        observed_at: UnixMillis,
    ) -> Result<(), TaintCacheError> {
        if snapshot.scope.tenant != expected.tenant || snapshot.scope.tree != expected.tree {
            return Err(TaintCacheError::ScopeMismatch);
        }
        if expected.minimum < 1 {
            return Err(TaintCacheError::InvalidRevision);
        }
        if snapshot.scope.minimum < expected.minimum {
            return Err(TaintCacheError::RevisionRollback);
        }
        self.record(snapshot, observed_at)
    }

    /// Queries the authoritative primary [`Authority`] for `scope`, records
    /// the verified snapshot monotonically at `observed_at`, and returns the
    /// resulting [`TaintView`].
    ///
    /// # Errors
    /// Returns [`Unavailable`] if the primary authority is unreachable, times
    /// out, returns a mismatched scope, reports a rollback, or the cache
    /// rejects the observation.
    pub async fn refresh_from_authority(
        &self,
        authority: &Authority,
        scope: &Scope,
        observed_at: UnixMillis,
    ) -> Result<TaintView, Unavailable> {
        let snapshot = authority.sink_snapshot(scope).await?;
        self.record_for_scope(scope, &snapshot, observed_at)
            .map_err(|_| Unavailable)?;
        // `Snapshot::view` does not apply the cache freshness or clock checks.
        // The cache view is the monotonic, fail-closed answer.
        Ok(self.taint_view(&scope.tenant, &scope.tree, observed_at))
    }

    /// Marks the observation unavailable until refreshed. Preserve the
    /// revision and flag floors even when the view is unknown.
    ///
    /// # Errors
    /// Returns [`TaintCacheError::LockPoisoned`] if the cache lock is poisoned.
    pub fn invalidate(&self, tenant: &Namespace, tree: &Txn) -> Result<(), TaintCacheError> {
        let mut map = self
            .entries
            .write()
            .map_err(|_| TaintCacheError::LockPoisoned)?;
        if let Some(entry) = map.get_mut(&(tenant.clone(), tree.clone())) {
            entry.pending = true;
        }
        Ok(())
    }

    /// Number of currently cached `(tenant, tree)` entries.
    ///
    /// # Errors
    /// Returns [`TaintCacheError::LockPoisoned`] if the cache lock is poisoned.
    pub fn len(&self) -> Result<usize, TaintCacheError> {
        let map = self
            .entries
            .read()
            .map_err(|_| TaintCacheError::LockPoisoned)?;
        Ok(map.len())
    }

    /// Whether the cache holds no entries.
    ///
    /// # Errors
    /// Returns [`TaintCacheError::LockPoisoned`] if the cache lock is poisoned.
    pub fn is_empty(&self) -> Result<bool, TaintCacheError> {
        Ok(self.len()? == 0)
    }
}

impl TaintSource for MonotonicTaintCache {
    fn taint_view(&self, tenant: &Namespace, tree: &Txn, now: UnixMillis) -> TaintView {
        let Ok(map) = self.entries.read() else {
            return TaintView::Unknown;
        };
        let Some(entry) = map.get(&(tenant.clone(), tree.clone())) else {
            return TaintView::Unknown;
        };
        entry.view_at(now, self.max_age)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::live_taint::Exposure;

    fn ns(value: &str) -> Namespace {
        Namespace::parse(value).unwrap()
    }

    fn txn(id: u64) -> Txn {
        Txn::parse(&format!("del-00000000-0000-4000-8000-{id:012}")).unwrap()
    }

    fn snapshot(
        tenant: &str,
        tree: u64,
        minimum: i64,
        flags: TaintFlags,
        pending: bool,
    ) -> Snapshot {
        Snapshot {
            scope: Scope {
                tenant: ns(tenant),
                tree: txn(tree),
                minimum,
            },
            exposure: Exposure {
                flags,
                labels: BTreeSet::new(),
            },
            pending,
        }
    }

    #[test]
    fn constructor_rejects_invalid_bounds() {
        assert_eq!(
            MonotonicTaintCache::new(Duration::ZERO, 10).unwrap_err(),
            TaintCacheError::InvalidMaxAge
        );
        assert_eq!(
            MonotonicTaintCache::new(CALL_DEADLINE + Duration::from_millis(1), 10).unwrap_err(),
            TaintCacheError::InvalidMaxAge
        );
        assert_eq!(
            MonotonicTaintCache::new(Duration::from_secs(5), 0).unwrap_err(),
            TaintCacheError::InvalidCapacity
        );
        assert_eq!(
            MonotonicTaintCache::new(Duration::from_secs(5), MAX_CACHED_TREES + 1).unwrap_err(),
            TaintCacheError::InvalidCapacity
        );
    }

    #[test]
    fn unknown_taint_source_always_fails_closed() {
        let src = UnknownTaintSource;
        assert_eq!(
            src.taint_view(&ns("alpha"), &txn(1), UnixMillis(1_000)),
            TaintView::Unknown
        );
    }

    #[test]
    fn fresh_snapshot_resolves_and_isolates_tenants() {
        let cache = MonotonicTaintCache::new(Duration::from_secs(10), 16).unwrap();
        let snap = snapshot("alpha", 1, 1, TaintFlags::CLEAN, false);
        cache.record(&snap, UnixMillis(10_000)).unwrap();

        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(15_000)),
            TaintView::Known(TaintFlags::CLEAN)
        );
        // Cross-tenant lookup must fail closed to Unknown.
        assert_eq!(
            cache.taint_view(&ns("beta"), &txn(1), UnixMillis(15_000)),
            TaintView::Unknown
        );
        // Unknown tree must fail closed to Unknown.
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(2), UnixMillis(15_000)),
            TaintView::Unknown
        );
    }

    #[test]
    fn stale_or_backward_clock_or_pending_fails_closed() {
        let cache = MonotonicTaintCache::new(Duration::from_secs(10), 16).unwrap();
        let clean = snapshot("alpha", 1, 1, TaintFlags::CLEAN, false);
        cache.record(&clean, UnixMillis(10_000)).unwrap();

        // Exact boundary is still fresh.
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(20_000)),
            TaintView::Known(TaintFlags::CLEAN)
        );
        // One millisecond past max_age fails closed.
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(20_001)),
            TaintView::Unknown
        );
        // Backward clock skew fails closed.
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(9_999)),
            TaintView::Unknown
        );

        // Pending read forces Unknown even when fresh.
        let pending = snapshot("alpha", 1, 2, TaintFlags::CLEAN, true);
        cache.record(&pending, UnixMillis(21_000)).unwrap();
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(21_000)),
            TaintView::Unknown
        );
    }

    #[test]
    fn rejects_revision_rollback_taint_downgrade_and_clock_rollback() {
        let cache = MonotonicTaintCache::new(Duration::from_secs(10), 16).unwrap();
        assert_eq!(
            cache
                .record(
                    &snapshot("alpha", 1, 0, TaintFlags::CLEAN, false),
                    UnixMillis(1_000),
                )
                .unwrap_err(),
            TaintCacheError::InvalidRevision
        );

        let tainted = TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        };
        cache
            .record(&snapshot("alpha", 1, 5, tainted, false), UnixMillis(10_000))
            .unwrap();

        // Revision rollback refused.
        assert_eq!(
            cache
                .record(&snapshot("alpha", 1, 4, tainted, false), UnixMillis(11_000))
                .unwrap_err(),
            TaintCacheError::RevisionRollback
        );

        // Taint downgrade refused even at a higher revision.
        assert_eq!(
            cache
                .record(
                    &snapshot("alpha", 1, 6, TaintFlags::CLEAN, false),
                    UnixMillis(11_000),
                )
                .unwrap_err(),
            TaintCacheError::TaintDowngrade
        );

        // Backward observation timestamp refused.
        assert_eq!(
            cache
                .record(&snapshot("alpha", 1, 6, tainted, false), UnixMillis(9_999))
                .unwrap_err(),
            TaintCacheError::ClockRollback
        );

        // Taint stays intact.
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(12_000)),
            TaintView::Known(tainted)
        );
    }

    #[test]
    fn capacity_eviction_preserves_tainted_entries_and_evicted_fails_closed() {
        let cache = MonotonicTaintCache::new(Duration::from_secs(30), 2).unwrap();
        let tainted = TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        };
        cache
            .record(&snapshot("alpha", 1, 1, tainted, false), UnixMillis(1_000))
            .unwrap();
        cache
            .record(
                &snapshot("alpha", 2, 1, TaintFlags::CLEAN, false),
                UnixMillis(2_000),
            )
            .unwrap();
        // Inserting a third entry evicts the untainted entry even though the
        // tainted entry is older; evicted entry resolves to Unknown.
        cache
            .record(
                &snapshot("alpha", 3, 1, TaintFlags::CLEAN, false),
                UnixMillis(3_000),
            )
            .unwrap();

        assert_eq!(cache.len().unwrap(), 2);
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(3_000)),
            TaintView::Known(tainted)
        );
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(2), UnixMillis(3_000)),
            TaintView::Unknown
        );
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(3), UnixMillis(3_000)),
            TaintView::Known(TaintFlags::CLEAN)
        );
    }

    #[test]
    fn a_stale_observation_is_known_on_the_snapshot_and_unknown_in_the_cache() {
        let cache = MonotonicTaintCache::new(Duration::from_secs(10), 16).unwrap();
        let snap = snapshot("alpha", 1, 1, TaintFlags::CLEAN, false);
        cache.record(&snap, UnixMillis(1_000)).unwrap();
        // `refresh_from_authority` must return this cache view, not
        // `Snapshot::view`, which ignores freshness.
        assert_eq!(snap.view(), TaintView::Known(TaintFlags::CLEAN));
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(12_000)),
            TaintView::Unknown
        );
    }

    #[test]
    fn capacity_does_not_evict_a_tainted_entry() {
        let cache = MonotonicTaintCache::new(Duration::from_secs(30), 1).unwrap();
        let tainted = TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        };
        cache
            .record(&snapshot("alpha", 1, 1, tainted, false), UnixMillis(1_000))
            .unwrap();
        cache
            .record(
                &snapshot("alpha", 2, 1, TaintFlags::CLEAN, false),
                UnixMillis(2_000),
            )
            .unwrap();

        assert_eq!(cache.len().unwrap(), 1);
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(2_000)),
            TaintView::Known(tainted)
        );
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(2), UnixMillis(2_000)),
            TaintView::Unknown
        );
        // The floor is still there, so a later clean snapshot cannot downgrade it.
        assert_eq!(
            cache
                .record(
                    &snapshot("alpha", 1, 2, TaintFlags::CLEAN, false),
                    UnixMillis(3_000),
                )
                .unwrap_err(),
            TaintCacheError::TaintDowngrade
        );
    }

    #[test]
    fn expiry_skew_and_invalidation_preserve_the_taint_floor() {
        let cache = MonotonicTaintCache::new(Duration::from_secs(1), 1).unwrap();
        let flags = TaintFlags {
            sensitive_data: true,
            untrusted_content: false,
        };
        let first = snapshot("alpha", 1, 5, flags, false);
        cache.record(&first, UnixMillis(2_000)).unwrap();
        let other = snapshot("alpha", 2, 1, TaintFlags::CLEAN, false);
        let downgrade = snapshot("alpha", 1, 6, TaintFlags::CLEAN, false);
        for at in [UnixMillis(1_999), UnixMillis(3_001)] {
            cache.record(&other, at).unwrap();
            assert_eq!(
                cache.taint_view(&ns("alpha"), &txn(2), at),
                TaintView::Unknown
            );
            assert_eq!(
                cache.record(&downgrade, UnixMillis(4_000)),
                Err(TaintCacheError::TaintDowngrade)
            );
        }
        cache.invalidate(&ns("alpha"), &txn(1)).unwrap();
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(2_500)),
            TaintView::Unknown
        );
        assert_eq!(
            cache.record(&downgrade, UnixMillis(4_000)),
            Err(TaintCacheError::TaintDowngrade)
        );
        cache.record(&first, UnixMillis(4_000)).unwrap();
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(4_000)),
            TaintView::Known(flags)
        );
    }

    #[test]
    fn trusted_minimum_applies_even_before_the_first_observation() {
        let cache = MonotonicTaintCache::with_defaults();
        let earlier = snapshot("alpha", 1, 4, TaintFlags::CLEAN, false);
        let mut expected = earlier.scope.clone();
        expected.minimum = 5;
        assert_eq!(
            cache.record_for_scope(&expected, &earlier, UnixMillis(1_000)),
            Err(TaintCacheError::RevisionRollback)
        );
        assert!(cache.is_empty().unwrap());
    }

    #[test]
    fn invalidate_reverts_entry_to_unknown() {
        let cache = MonotonicTaintCache::new(Duration::from_secs(10), 16).unwrap();
        cache
            .record(
                &snapshot("alpha", 1, 1, TaintFlags::CLEAN, false),
                UnixMillis(1_000),
            )
            .unwrap();
        cache.invalidate(&ns("alpha"), &txn(1)).unwrap();
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(1_500)),
            TaintView::Unknown
        );
    }

    #[test]
    fn record_for_scope_rejects_mismatched_tenant_or_tree() {
        let cache = MonotonicTaintCache::new(Duration::from_secs(10), 16).unwrap();
        let expected = Scope {
            tenant: ns("alpha"),
            tree: txn(1),
            minimum: 1,
        };
        let wrong_tenant = snapshot("beta", 1, 1, TaintFlags::CLEAN, false);
        assert_eq!(
            cache
                .record_for_scope(&expected, &wrong_tenant, UnixMillis(1_000))
                .unwrap_err(),
            TaintCacheError::ScopeMismatch
        );
        let wrong_tree = snapshot("alpha", 2, 1, TaintFlags::CLEAN, false);
        assert_eq!(
            cache
                .record_for_scope(&expected, &wrong_tree, UnixMillis(1_000))
                .unwrap_err(),
            TaintCacheError::ScopeMismatch
        );
        assert!(cache.is_empty().unwrap());

        let matching = snapshot("alpha", 1, 1, TaintFlags::CLEAN, false);
        cache
            .record_for_scope(&expected, &matching, UnixMillis(1_000))
            .unwrap();
        assert_eq!(
            cache.taint_view(&ns("alpha"), &txn(1), UnixMillis(1_500)),
            TaintView::Known(TaintFlags::CLEAN)
        );
    }

    #[test]
    fn expired_tainted_slot_reclaimed_only_past_tree_max_ttl_plus_margin() {
        let cache = MonotonicTaintCache::new(Duration::from_secs(1), 1).unwrap();
        let tainted = TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        };
        cache
            .record(&snapshot("alpha", 1, 1, tainted, false), UnixMillis(10_000))
            .unwrap();

        // Still within TREE_MAX_TTL + 5m: tainted slot is protected.
        let within_retention = UnixMillis(
            10_000
                + i64::try_from(tatarus_core::limits::delegation::TREE_MAX_TTL.as_secs()).unwrap()
                    * 1_000,
        );
        cache
            .record(
                &snapshot("beta", 2, 1, TaintFlags::CLEAN, false),
                within_retention,
            )
            .unwrap();
        assert_eq!(
            cache.taint_view(&ns("beta"), &txn(2), within_retention),
            TaintView::Unknown
        );

        // Past TREE_MAX_TTL + 5m: dead tree's slot can be reclaimed so fresh
        // tenants are not permanently wedged.
        let past_retention = UnixMillis(within_retention.0 + 5 * 60 * 1_000 + 1);
        cache
            .record(
                &snapshot("beta", 2, 1, TaintFlags::CLEAN, false),
                past_retention,
            )
            .unwrap();
        assert_eq!(
            cache.taint_view(&ns("beta"), &txn(2), past_retention),
            TaintView::Known(TaintFlags::CLEAN)
        );
    }
}
