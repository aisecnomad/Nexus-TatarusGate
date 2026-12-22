//! Gate 3 for a route: a sliding window of calls per minute.
//!
//! The Registry gives a route an optional `rate_per_minute`. A call takes a
//! slot when it is admitted and the slot counts for one minute, whether the
//! call went on or not, unless the pipeline hands the reservation back
//! unused (see [`RouteLimiter::release`]), in which case the slot is freed at
//! once. A route without a rate has no limit here; the Engine's budget
//! ledger still bounds its calls.
//!
//! A request the gateway answers itself reaches no Engine and no budget, so
//! [`DiscoveryLimiter`] also holds each caller to a fixed count a minute
//! (ADR 0033).

use std::collections::{BTreeMap, HashMap, VecDeque};

use tatarus_core::{PodUid, RouteId, SpiffeId, UnixMillis};
use tatarus_pep::Reservation;

/// One minute, the Registry's rate window.
const WINDOW_MS: i64 = 60_000;

/// Requests of one caller on one route that the gateway answers itself in a
/// minute. A judgement and not a measurement: it leaves a client two a second,
/// and bounds what one caller can have the gateway fetch and record.
pub(crate) const DISCOVERY_PER_MINUTE: usize = 120;
/// Callers counted at once.
const MAX_DISCOVERY_CALLERS: usize = 4096;

/// Whose discovery requests are counted together: the route, the agent and the
/// pod its certificate names.
pub(crate) type DiscoveryCaller = (RouteId, SpiffeId, PodUid);

/// A sliding window of the requests each caller had the gateway answer.
#[derive(Debug, Default)]
pub(crate) struct DiscoveryLimiter {
    callers: BTreeMap<DiscoveryCaller, VecDeque<UnixMillis>>,
}

impl DiscoveryLimiter {
    /// An empty limiter.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Counts a request of `caller` at `now`, or says when it may ask again. A
    /// refused request is not counted. When the table is full of callers seen
    /// in the last minute, a further one is refused and none is forgotten.
    pub(crate) fn take(&mut self, caller: DiscoveryCaller, now: UnixMillis) -> Result<(), Limited> {
        let floor = now.0.saturating_sub(WINDOW_MS);
        if self.callers.len() >= MAX_DISCOVERY_CALLERS && !self.callers.contains_key(&caller) {
            self.callers
                .retain(|_, taken| taken.back().is_some_and(|at| at.0 > floor));
            if self.callers.len() >= MAX_DISCOVERY_CALLERS {
                return Err(Limited {
                    retry_after_secs: 60,
                });
            }
        }
        let taken = self.callers.entry(caller).or_default();
        while taken.front().is_some_and(|at| at.0 <= floor) {
            taken.pop_front();
        }
        if taken.len() >= DISCOVERY_PER_MINUTE {
            let oldest = taken.front().copied().unwrap_or(now);
            return Err(Limited::until_free(oldest, now));
        }
        taken.push_back(now);
        Ok(())
    }
}

/// The admitted calls of one route in the current window.
#[derive(Debug, Default)]
struct Window {
    /// When each admitted call took its slot, oldest first.
    taken: VecDeque<(u64, UnixMillis)>,
}

/// A rate limiter over the routes of one deployment.
#[derive(Debug, Default)]
pub struct RouteLimiter {
    next: u64,
    windows: BTreeMap<RouteId, Window>,
    /// Which route each outstanding reservation belongs to.
    outstanding: HashMap<u64, RouteId>,
}

/// Why a call was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limited {
    /// Seconds until a slot frees, at least one.
    pub retry_after_secs: u32,
}

impl Limited {
    /// The wait at `now` until the slot taken at `oldest` leaves the window.
    fn until_free(oldest: UnixMillis, now: UnixMillis) -> Self {
        let free_in_ms = oldest
            .0
            .saturating_add(WINDOW_MS)
            .saturating_sub(now.0)
            .max(1);
        let retry_after_secs = u32::try_from(free_in_ms.saturating_add(999) / 1000)
            .unwrap_or(u32::MAX)
            .max(1);
        Self { retry_after_secs }
    }
}

impl RouteLimiter {
    /// An empty limiter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes a slot on `route` at `now`, or says when one frees. `rate` is
    /// the route's calls per minute; `None` admits without counting.
    pub fn reserve(
        &mut self,
        route: &RouteId,
        rate: Option<u32>,
        now: UnixMillis,
    ) -> Result<Reservation, Limited> {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        let Some(rate) = rate else {
            return Ok(Reservation(id));
        };
        let window = self.windows.entry(route.clone()).or_default();
        let floor = now.0.saturating_sub(WINDOW_MS);
        while let Some(&(old, at)) = window.taken.front() {
            if at.0 > floor {
                break;
            }
            window.taken.pop_front();
            self.outstanding.remove(&old);
        }
        if window.taken.len() >= rate as usize {
            let oldest = window.taken.front().map_or(now, |&(_, at)| at);
            return Err(Limited::until_free(oldest, now));
        }
        window.taken.push_back((id, now));
        self.outstanding.insert(id, route.clone());
        Ok(Reservation(id))
    }

    /// Frees a slot the call never used: the pipeline gave the reservation
    /// back before the call was sent. Unknown or already-settled
    /// reservations are ignored.
    pub fn release(&mut self, reservation: Reservation) {
        let Some(route) = self.outstanding.remove(&reservation.0) else {
            return;
        };
        if let Some(window) = self.windows.get_mut(&route) {
            window.taken.retain(|&(id, _)| id != reservation.0);
        }
    }

    /// Keeps the slot for the rest of its window: the call was sent.
    pub fn settle(&mut self, reservation: Reservation) {
        self.outstanding.remove(&reservation.0);
    }

    /// How many slots `route` has taken in the current window.
    #[must_use]
    pub fn taken(&self, route: &RouteId) -> usize {
        self.windows.get(route).map_or(0, |w| w.taken.len())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn route() -> RouteId {
        RouteId::parse("payments-v1").unwrap()
    }

    #[test]
    fn the_rate_bounds_a_minute_and_a_released_slot_is_free_again() {
        let mut limiter = RouteLimiter::new();
        let now = UnixMillis(1_000_000);
        let first = limiter.reserve(&route(), Some(2), now).unwrap();
        let _second = limiter.reserve(&route(), Some(2), now).unwrap();
        let limited = limiter.reserve(&route(), Some(2), now).unwrap_err();
        assert_eq!(limited.retry_after_secs, 60);
        limiter.release(first);
        assert!(limiter.reserve(&route(), Some(2), now).is_ok());
        assert!(limiter.reserve(&route(), Some(2), now).is_err());
        let later = UnixMillis(now.0 + WINDOW_MS);
        assert!(limiter.reserve(&route(), Some(2), later).is_ok());
    }

    #[test]
    fn a_settled_slot_stays_taken_and_an_unlimited_route_never_waits() {
        let mut limiter = RouteLimiter::new();
        let now = UnixMillis(5_000);
        let slot = limiter.reserve(&route(), Some(1), now).unwrap();
        limiter.settle(slot);
        limiter.release(slot);
        assert_eq!(limiter.taken(&route()), 1);
        assert!(limiter.reserve(&route(), Some(1), now).is_err());
        for _ in 0..100 {
            assert!(limiter.reserve(&route(), None, now).is_ok());
        }
        assert_eq!(limiter.taken(&route()), 1);
    }

    fn caller(n: u64) -> DiscoveryCaller {
        (
            route(),
            SpiffeId::parse("spiffe://acme.internal/ns/finance/sa/agent").unwrap(),
            PodUid::parse(&format!("00000000-0000-4000-8000-{n:012x}")).unwrap(),
        )
    }

    #[test]
    fn each_caller_has_its_own_minute_of_discovery() {
        let mut limiter = DiscoveryLimiter::new();
        let now = UnixMillis(1_000_000);
        for _ in 0..DISCOVERY_PER_MINUTE {
            limiter.take(caller(1), now).unwrap();
        }
        let limited = limiter.take(caller(1), now).unwrap_err();
        assert_eq!(limited.retry_after_secs, 60);
        limiter.take(caller(2), now).unwrap();
        // A refused request was not counted: the whole window is free again.
        let later = UnixMillis(now.0 + WINDOW_MS);
        for _ in 0..DISCOVERY_PER_MINUTE {
            limiter.take(caller(1), later).unwrap();
        }
    }

    #[test]
    fn a_full_table_refuses_a_new_caller_until_an_old_one_has_gone_quiet() {
        let mut limiter = DiscoveryLimiter::new();
        let now = UnixMillis(1_000_000);
        for n in 0..MAX_DISCOVERY_CALLERS {
            limiter.take(caller(n as u64), now).unwrap();
        }
        let next = caller(MAX_DISCOVERY_CALLERS as u64);
        assert!(limiter.take(next.clone(), now).is_err());
        // A caller already counted is not turned away by the full table.
        limiter.take(caller(0), now).unwrap();
        limiter.take(next, UnixMillis(now.0 + WINDOW_MS)).unwrap();
    }
}
