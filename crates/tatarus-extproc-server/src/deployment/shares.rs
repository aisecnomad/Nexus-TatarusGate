//! Gate 3's bulkheads: how much of the gateway one caller may hold.
//!
//! A call holds one of the server's worker threads until its request path
//! ends. Mostly that is a moment. For a call whose body never arrives it is the
//! server's whole wait, ten seconds unless set, and a caller spends nothing to
//! send headers without a body. Without a limit for each caller, one delegation
//! tree could hold every worker and have everyone else refused.
//!
//! A tenant is a namespace: the one in the SPIFFE ID of the workload whose
//! certificate Envoy forwarded and whose credential gate 2 verified. A tenant
//! may hold a part of the workers, and each of its delegation trees a part of
//! that. A call over either limit is refused with `429` before it takes a slot
//! of the route's rate. Nothing is queued.
//!
//! The counts are in this process's memory and cover the request path only. A
//! call that was sent and waits for its backend holds no worker and is not
//! counted here. The Engine's behaviour detector bounds those for each tree.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use tatarus_core::{Namespace, Txn};

use super::LockPoisoned;

/// The most calls one delegation tree holds, unless the deployment says
/// otherwise. It is above the ten calls in flight that both of the behaviour
/// detector's built-in profiles allow a tree.
const DEFAULT_PER_TREE: usize = 16;

/// One tenant holds at most one worker in this many, unless the deployment
/// says otherwise.
const DEFAULT_TENANT_FRACTION: usize = 4;

/// How many calls one caller may have on the request path at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerLimits {
    per_tenant: usize,
    per_tree: usize,
}

/// Why [`CallerLimits::new`] refused its limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallerLimitsError {
    /// A limit of zero refuses every call.
    #[error("a limit on calls in flight must be above zero")]
    Zero,
    /// A tenant's limit above the server's is no limit.
    #[error("one tenant may hold {per_tenant} calls, and the server runs only {workers}")]
    TenantAboveServer {
        /// The tenant's limit.
        per_tenant: usize,
        /// How many calls the server runs at once.
        workers: usize,
    },
    /// A tree's limit above its tenant's is no limit.
    #[error("one delegation tree may hold {per_tree} calls, and its tenant only {per_tenant}")]
    TreeAboveTenant {
        /// The tree's limit.
        per_tree: usize,
        /// The tenant's limit.
        per_tenant: usize,
    },
}

impl CallerLimits {
    /// The limits for a server that runs `workers` calls at once. A tenant's
    /// limit that is not given is a quarter, rounded up. A tree's is 16, or the
    /// tenant's limit when that is lower.
    ///
    /// # Errors
    /// [`CallerLimitsError`] for a limit of zero, a tenant's limit above the
    /// server's, and a tree's above its tenant's.
    pub fn new(
        workers: usize,
        per_tenant: Option<usize>,
        per_tree: Option<usize>,
    ) -> Result<Self, CallerLimitsError> {
        let per_tenant = per_tenant.unwrap_or_else(|| workers.div_ceil(DEFAULT_TENANT_FRACTION));
        let per_tree = per_tree.unwrap_or_else(|| DEFAULT_PER_TREE.min(per_tenant));
        if per_tenant == 0 || per_tree == 0 {
            return Err(CallerLimitsError::Zero);
        }
        if per_tenant > workers {
            return Err(CallerLimitsError::TenantAboveServer {
                per_tenant,
                workers,
            });
        }
        if per_tree > per_tenant {
            return Err(CallerLimitsError::TreeAboveTenant {
                per_tree,
                per_tenant,
            });
        }
        Ok(Self {
            per_tenant,
            per_tree,
        })
    }

    /// How many calls one tenant may hold.
    #[must_use]
    pub const fn per_tenant(&self) -> usize {
        self.per_tenant
    }

    /// How many calls one delegation tree of a tenant may hold.
    #[must_use]
    pub const fn per_tree(&self) -> usize {
        self.per_tree
    }
}

/// The calls held now. A caller that holds none has no entry, so the size is
/// bounded by the server's workers.
#[derive(Debug, Default)]
struct Held {
    by_tenant: BTreeMap<Namespace, usize>,
    by_tree: BTreeMap<(Namespace, Txn), usize>,
}

/// Counts the calls each caller holds against [`CallerLimits`].
#[derive(Debug)]
pub(crate) struct CallerShares {
    limits: CallerLimits,
    held: Mutex<Held>,
}

/// One call's place in its caller's share. Dropping it gives the place back,
/// however the call ends: forwarded, refused, abandoned or by a panic.
#[derive(Debug)]
#[must_use = "the place is given back as soon as this is dropped"]
pub(crate) struct CallerShare {
    shares: Arc<CallerShares>,
    key: (Namespace, Txn),
}

impl CallerShares {
    pub(crate) fn new(limits: CallerLimits) -> Self {
        Self {
            limits,
            held: Mutex::default(),
        }
    }

    /// Takes a place for a call of `tree`, made by a workload of `tenant`, or
    /// returns `None` when either of them holds all it may.
    pub(crate) fn take(
        self: &Arc<Self>,
        tenant: Namespace,
        tree: Txn,
    ) -> Result<Option<CallerShare>, LockPoisoned> {
        let key = (tenant, tree);
        let mut held = self.held.lock().map_err(|_| LockPoisoned)?;
        let of_tenant = held.by_tenant.get(&key.0).copied().unwrap_or(0);
        let of_tree = held.by_tree.get(&key).copied().unwrap_or(0);
        if of_tenant >= self.limits.per_tenant || of_tree >= self.limits.per_tree {
            return Ok(None);
        }
        held.by_tenant
            .insert(key.0.clone(), of_tenant.saturating_add(1));
        held.by_tree.insert(key.clone(), of_tree.saturating_add(1));
        Ok(Some(CallerShare {
            shares: Arc::clone(self),
            key,
        }))
    }
}

impl Drop for CallerShare {
    fn drop(&mut self) {
        // A poisoned lock refuses new calls. The counts must still come down,
        // and giving a place back is right whatever interrupted the last change.
        let mut held = self
            .shares
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        give_back(&mut held.by_tenant, &self.key.0);
        give_back(&mut held.by_tree, &self.key);
    }
}

fn give_back<K: Ord>(counts: &mut BTreeMap<K, usize>, key: &K) {
    if let Some(count) = counts.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn tenant(name: &str) -> Namespace {
        Namespace::parse(name).unwrap()
    }

    fn tree(n: u8) -> Txn {
        Txn::from_random([n; 16])
    }

    fn shares(per_tenant: usize, per_tree: usize) -> Arc<CallerShares> {
        Arc::new(CallerShares::new(
            CallerLimits::new(100, Some(per_tenant), Some(per_tree)).unwrap(),
        ))
    }

    #[test]
    fn a_tree_and_its_tenant_are_each_held_to_their_own_limit() {
        let shares = shares(3, 2);
        let take = |name, n| shares.take(tenant(name), tree(n)).unwrap();

        let first = take("finance", 1).unwrap();
        let _second = take("finance", 1).unwrap();
        assert!(take("finance", 1).is_none(), "the tree holds two");
        let _third = take("finance", 2).unwrap();
        assert!(take("finance", 2).is_none(), "the tenant holds three");
        assert!(take("finance", 3).is_none(), "the tenant holds three");

        // Another tenant has a share of its own, in the same tree too.
        let _other = take("payments", 1).unwrap();
        let _another = take("payments", 1).unwrap();
        assert!(take("payments", 1).is_none());

        drop(first);
        let _again = take("finance", 1).unwrap();
        assert!(take("finance", 3).is_none());
    }

    #[test]
    fn a_refused_call_takes_no_place() {
        let shares = shares(2, 1);
        let held = shares.take(tenant("finance"), tree(1)).unwrap().unwrap();
        for _ in 0..10 {
            assert!(shares.take(tenant("finance"), tree(1)).unwrap().is_none());
        }
        // The ten refusals did not use up the tenant's second place.
        let other = shares.take(tenant("finance"), tree(2)).unwrap().unwrap();
        drop((held, other));
        let held = shares.held.lock().unwrap();
        assert!(held.by_tenant.is_empty() && held.by_tree.is_empty());
    }

    #[test]
    fn concurrent_calls_cannot_together_pass_a_limit() {
        let shares = shares(8, 8);
        let start = std::sync::Barrier::new(32);
        let taken: Vec<_> = std::thread::scope(|scope| {
            let calls: Vec<_> = (0..32)
                .map(|n| {
                    let (shares, start) = (&shares, &start);
                    scope.spawn(move || {
                        start.wait();
                        shares.take(tenant("finance"), tree(n % 2)).unwrap()
                    })
                })
                .collect();
            calls
                .into_iter()
                .filter_map(|call| call.join().unwrap())
                .collect()
        });
        assert_eq!(taken.len(), 8);
        drop(taken);
        assert!(shares.held.lock().unwrap().by_tenant.is_empty());
    }

    #[test]
    fn a_poisoned_count_refuses_new_calls_and_still_takes_places_back() {
        let shares = shares(2, 2);
        let held = shares.take(tenant("finance"), tree(1)).unwrap().unwrap();
        std::thread::scope(|scope| {
            let interrupted = scope.spawn(|| {
                let _held = shares.held.lock().unwrap();
                panic!("a change was interrupted");
            });
            assert!(interrupted.join().is_err());
        });
        assert!(shares.take(tenant("payments"), tree(2)).is_err());
        drop(held);
        let left = shares.held.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(left.by_tenant.is_empty());
    }

    #[test]
    fn limits_default_to_a_part_of_the_server() {
        let limits = |workers, tenant, tree| {
            CallerLimits::new(workers, tenant, tree).map(|l| (l.per_tenant(), l.per_tree()))
        };
        assert_eq!(limits(256, None, None), Ok((64, 16)));
        assert_eq!(limits(257, None, None), Ok((65, 16)));
        assert_eq!(limits(5, None, None), Ok((2, 2)));
        assert_eq!(limits(8, None, None), Ok((2, 2)));
        assert_eq!(limits(1, None, None), Ok((1, 1)));
        assert_eq!(limits(256, Some(256), None), Ok((256, 16)));
        assert_eq!(limits(256, Some(10), None), Ok((10, 10)));
        assert_eq!(limits(256, None, Some(64)), Ok((64, 64)));

        for zero in [
            limits(0, None, None),
            limits(256, Some(0), None),
            limits(256, None, Some(0)),
        ] {
            assert_eq!(zero, Err(CallerLimitsError::Zero));
        }
        assert_eq!(
            limits(256, Some(257), None),
            Err(CallerLimitsError::TenantAboveServer {
                per_tenant: 257,
                workers: 256
            })
        );
        assert_eq!(
            limits(256, None, Some(65)),
            Err(CallerLimitsError::TreeAboveTenant {
                per_tree: 65,
                per_tenant: 64
            })
        );
    }
}
