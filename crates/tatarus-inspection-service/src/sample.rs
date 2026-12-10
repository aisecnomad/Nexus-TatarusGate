//! The sample of low-risk traffic that goes to the deep path, off the request
//! path, to measure what the fast path misses (`INS-139`).
//!
//! # The three parts
//!
//! 1. [`Sampler`] picks which calls. It looks at a call only after the fast
//!    path has passed it and the router has kept it on the fast path, and it
//!    answers with work that does not depend on the answer.
//! 2. [`SampleQueue`] holds the picked calls until a worker takes them. It is
//!    bounded, it never blocks the caller, and when it is full it drops the
//!    new call and counts the drop.
//! 3. [`crate::measure::MissMeasurement`], held inside the queue, counts what
//!    the deep path said about each call that was audited.
//!
//! # Why a sample cannot change a call
//!
//! A sampled call has already been decided: the sampler is given the final
//! fast-path action and the routing decision, and it returns a
//! [`SampleDecision`], which is not an
//! [`InspectionAction`]. The queue holds
//! a payload the caller chose (the structured auditor view) and gives it back
//! to a worker. The worker's result goes into [`SampleQueue::resolve`], which
//! returns whether the call was one it knew about, and nothing else. No type
//! here carries a verdict back to the call, to its receipt or to its taint, so
//! there is no code path by which a verdict could alter an outcome.
//!
//! That an [`AuditVerdict`] has no conversion into an [`InspectionAction`] is
//! checked by a test that probes for the missing `Into`, which fails if the
//! conversion appears. (A `compile_fail` doctest would pass on any compile
//! error, so it would not show it.)
//!
//! # Why the choice is keyed
//!
//! The choice for a call is a keyed function of the call's digest. If it were
//! a plain hash, or a counter, an agent that learned the rule could shape its
//! calls to fall outside the sample, and what the sample measures would be
//! what the agent chose to show. The key is held by the Engine, never reaches
//! the model, and is not derived from anything the agent sends. The choice is
//! the same every time for the same call, so retrying a call cannot be used
//! to draw again.
//!
//! The sampler does the same work for a call it selects and a call it skips:
//! one keyed hash and a comparison. What happens to a selected call (building
//! the view, queueing it) is for the caller to do after the response has
//! gone, which is what "off the request path" means; this crate cannot make
//! the caller do it, and a caller that builds the view before it replies has
//! made sampled calls slower than the others.
//!
//! # What is sampled, and what is not
//!
//! A call is eligible when its route uses the deep path on risk
//! ([`RouterMode::DeepOnRisk`]), the router kept it on the fast path, and the
//! fast path passed it. A route set to `fast_only` has chosen not to send its
//! traffic to the deep path, and the sample respects that: the deep path's
//! processing domain may not be one the route's data may go to. A call the
//! router escalated is audited anyway, and a call the fast path restricted is
//! not one the fast path *missed*. This is this crate's reading of the
//! specification, which does not say (`INS-Q5`); the sample rate is also
//! unstated, so [`SampleRate`] has no default.
//!
//! # Priority
//!
//! The sample is the lowest-priority use of the deep path. A worker that must
//! choose between a sampled call and an escalated one takes the escalated
//! call, and when the deep path is short of capacity it is the sample that is
//! shed first (`INS-198`, `INS-199`). The queue's drop counts are how that
//! shows up in the measurement.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::time::Duration;

use tatarus_core::{Namespace, Sha256Digest};
use tatarus_crypto::{HmacKey, hmac_sha256_fields};
use tatarus_inspection::{AuditVerdict, InspectionAction, RouterMode, RoutingDecision};

use crate::measure::{MissMeasurement, MissReport};

const SAMPLE_DOMAIN: &[u8] = b"tatarus/fast-path-sample/v1";
const FULL_BPS: u16 = 10_000;

/// The most items a queue may be configured to hold.
pub const MAX_QUEUE_ITEMS: usize = 100_000;

/// The most items a queue may be configured to have out with workers.
pub const MAX_IN_FLIGHT: usize = 10_000;

/// The longest a queue may be configured to keep a call, waiting or with a
/// worker: one day.
pub const MAX_AGE: Duration = Duration::from_secs(86_400);

/// A share of eligible calls, in basis points: `1` is one call in 10,000 and
/// `10_000` is every eligible call.
///
/// There is no default and no zero. The specification asks for a sample and
/// gives no rate (`INS-Q5`); a rate of zero would be a sample that measures
/// nothing and looks like one that does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SampleRate(u16);

/// A sample rate outside 1 to 10,000 basis points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the sample rate must be from 1 to 10,000 basis points")]
pub struct SampleRateError;

impl SampleRate {
    /// A rate of `bps` basis points.
    ///
    /// # Errors
    /// [`SampleRateError`] for zero or a number above 10,000.
    pub const fn new(bps: u16) -> Result<Self, SampleRateError> {
        if bps == 0 || bps > FULL_BPS {
            Err(SampleRateError)
        } else {
            Ok(Self(bps))
        }
    }

    /// The rate in basis points.
    #[must_use]
    pub const fn bps(self) -> u16 {
        self.0
    }
}

/// The identity of a sampled call: the digest the Engine gives the call.
///
/// It is the same digest the receipt carries, so a verdict can be traced to
/// the call it was about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SampleId(Sha256Digest);

impl SampleId {
    /// The digest of the call.
    #[must_use]
    pub const fn call_digest(&self) -> &Sha256Digest {
        &self.0
    }
}

/// Why a call is not part of the population the sample draws from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotEligible {
    /// The route does not use the deep path on risk.
    RouteDoesNotUseDeepPath,
    /// The router sent the call to the deep path anyway.
    Escalated,
    /// The fast path did not pass the call, so it did not miss it.
    FastPathRestricted,
}

/// What the sampler decided about one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum SampleDecision {
    /// The call is not in the population.
    NotEligible(NotEligible),
    /// The call is in the population and was not selected.
    Skipped,
    /// The call was selected. Offer it to the queue once the response has
    /// gone.
    Selected(SampleId),
}

/// Picks the calls to sample.
pub struct Sampler {
    key: HmacKey,
    rate: SampleRate,
}

impl fmt::Debug for Sampler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sampler")
            .field("rate", &self.rate)
            .finish_non_exhaustive()
    }
}

impl Sampler {
    /// A sampler that selects `rate` of the calls it is asked about.
    ///
    /// `key` is a secret of the Engine's. It must not be one the agent can
    /// see or derive.
    #[must_use]
    pub const fn new(key: HmacKey, rate: SampleRate) -> Self {
        Self { key, rate }
    }

    /// The rate.
    #[must_use]
    pub const fn rate(&self) -> SampleRate {
        self.rate
    }

    /// Decides whether to sample the call with digest `call`.
    ///
    /// `mode` is the route's router mode, `routing` the router's decision and
    /// `fast_path` the final fast-path action for the call.
    pub fn decide(
        &self,
        call: &Sha256Digest,
        mode: RouterMode,
        routing: &RoutingDecision,
        fast_path: InspectionAction,
    ) -> SampleDecision {
        match mode {
            RouterMode::DeepOnRisk => {}
            RouterMode::FastOnly | RouterMode::DeepAlways => {
                return SampleDecision::NotEligible(NotEligible::RouteDoesNotUseDeepPath);
            }
        }
        match routing {
            RoutingDecision::FastPathOnly => {}
            RoutingDecision::EscalateToDeepPath { .. } => {
                return SampleDecision::NotEligible(NotEligible::Escalated);
            }
        }
        if fast_path != InspectionAction::Pass {
            return SampleDecision::NotEligible(NotEligible::FastPathRestricted);
        }
        // The same work for a call that is selected and one that is not.
        let tag = hmac_sha256_fields(&self.key, &[SAMPLE_DOMAIN, call.as_bytes()]);
        if draw_bps(&tag) < self.rate.bps() {
            SampleDecision::Selected(SampleId(*call))
        } else {
            SampleDecision::Skipped
        }
    }
}

/// A number from 0 to 9,999, uniform over the tag, for comparison with a rate.
fn draw_bps(tag: &[u8; 32]) -> u16 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *tag;
    let word = u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let scaled = u128::from(word)
        .saturating_mul(u128::from(FULL_BPS))
        .checked_shr(64)
        .unwrap_or(0);
    // `scaled` is below 10,000. If it were ever not, the call is not selected.
    u16::try_from(scaled).unwrap_or(u16::MAX)
}

/// Why a [`QueueConfig`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QueueConfigError {
    /// A size is zero or over its limit.
    #[error("a queue size is zero or over its limit")]
    Size,
    /// The share of one tenant is more than the whole queue.
    #[error("a tenant's share is more than the whole queue")]
    TenantShare,
    /// The age limit is zero or over [`MAX_AGE`].
    #[error("the age limit must be from 1 nanosecond to one day")]
    Age,
}

/// The bounds of a [`SampleQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueConfig {
    max_items: usize,
    max_per_tenant: usize,
    max_in_flight: usize,
    max_age: Duration,
}

impl QueueConfig {
    /// A queue that holds at most `max_items` calls, at most `max_per_tenant`
    /// of them from one tenant, has at most `max_in_flight` out with workers,
    /// and gives up on a call after `max_age`.
    ///
    /// # Errors
    /// [`QueueConfigError`] for a zero size, a size over [`MAX_QUEUE_ITEMS`]
    /// or [`MAX_IN_FLIGHT`], a tenant share above the queue, or an age that
    /// is zero or over [`MAX_AGE`].
    pub const fn new(
        max_items: usize,
        max_per_tenant: usize,
        max_in_flight: usize,
        max_age: Duration,
    ) -> Result<Self, QueueConfigError> {
        if max_items == 0
            || max_items > MAX_QUEUE_ITEMS
            || max_per_tenant == 0
            || max_in_flight == 0
            || max_in_flight > MAX_IN_FLIGHT
        {
            return Err(QueueConfigError::Size);
        }
        if max_per_tenant > max_items {
            return Err(QueueConfigError::TenantShare);
        }
        if max_age.is_zero() || max_age.as_secs() > MAX_AGE.as_secs() {
            return Err(QueueConfigError::Age);
        }
        Ok(Self {
            max_items,
            max_per_tenant,
            max_in_flight,
            max_age,
        })
    }
}

/// What the queue did with an offered call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Offer {
    /// The call is in the queue.
    Queued,
    /// The call, or a call with the same digest, was already offered.
    Duplicate,
    /// The queue is full. The call was dropped.
    QueueFull,
    /// The call's tenant has its whole share of the queue. The call was
    /// dropped.
    TenantFull,
}

/// A call a worker has taken from the queue.
#[derive(Debug)]
pub struct Sampled<T> {
    id: SampleId,
    tenant: Namespace,
    payload: T,
}

impl<T> Sampled<T> {
    /// The identity of the call.
    #[must_use]
    pub const fn id(&self) -> &SampleId {
        &self.id
    }

    /// The tenant of the call.
    #[must_use]
    pub const fn tenant(&self) -> &Namespace {
        &self.tenant
    }

    /// What was queued with the call.
    #[must_use]
    pub const fn payload(&self) -> &T {
        &self.payload
    }

    /// Gives up the payload.
    #[must_use]
    pub fn into_payload(self) -> T {
        self.payload
    }
}

/// How a worker's audit of a sampled call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// The auditor gave a verdict.
    Verdict(AuditVerdict),
    /// The auditor did not answer, or its answer was refused.
    Unanswered,
}

#[derive(Debug)]
struct Queued<T> {
    id: SampleId,
    tenant: Namespace,
    payload: T,
    queued_at: Duration,
}

/// The calls selected for audit, waiting for a worker, and the measurement
/// they produce.
///
/// Every operation is bounded and none blocks or does I/O, so the queue can
/// be used on the Engine's own thread. It is not shared between threads
/// without a lock.
#[derive(Debug)]
pub struct SampleQueue<T> {
    config: QueueConfig,
    queue: VecDeque<Queued<T>>,
    per_tenant: BTreeMap<Namespace, usize>,
    in_flight: BTreeMap<SampleId, Duration>,
    known: BTreeSet<SampleId>,
    known_order: VecDeque<SampleId>,
    measurement: MissMeasurement,
    last: Duration,
    clock_resets: u64,
}

impl<T> SampleQueue<T> {
    /// An empty queue.
    #[must_use]
    pub fn new(config: QueueConfig) -> Self {
        Self {
            config,
            queue: VecDeque::new(),
            per_tenant: BTreeMap::new(),
            in_flight: BTreeMap::new(),
            known: BTreeSet::new(),
            known_order: VecDeque::new(),
            measurement: MissMeasurement::new(),
            last: Duration::ZERO,
            clock_resets: 0,
        }
    }

    /// How many times the queue has found a reading far behind the latest one
    /// and started its clock over from it. The times are on one monotonic
    /// clock from one origin; a count that grows means they are not.
    #[must_use]
    pub const fn clock_resets(&self) -> u64 {
        self.clock_resets
    }

    /// The report for what the queue has counted so far.
    #[must_use]
    pub fn report(&self) -> MissReport {
        self.measurement.report()
    }

    /// Calls waiting for a worker.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Calls a worker has taken and not yet resolved.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.in_flight.len()
    }

    /// The time: the reading, or the latest one already seen when the reading
    /// is a little behind it, so that time never runs backwards inside the
    /// queue.
    ///
    /// A reading behind the latest by more than the age limit cannot be a
    /// small step back. It is a clock that was reset, or an earlier reading
    /// that was wrong (one `Duration::MAX` is enough). Holding the high-water
    /// mark there would stop every call ageing until real time caught up, so
    /// the queue starts its clock over from the reading: the times it holds
    /// are brought back to it, so what was waiting ages from now, and the
    /// reset is counted.
    fn observe(&mut self, now: Duration) -> Duration {
        if now >= self.last {
            self.last = now;
        } else if self.last.saturating_sub(now) > self.config.max_age {
            self.last = now;
            self.clock_resets = self.clock_resets.saturating_add(1);
            for item in &mut self.queue {
                item.queued_at = item.queued_at.min(now);
            }
            for taken_at in self.in_flight.values_mut() {
                *taken_at = (*taken_at).min(now);
            }
        }
        self.last
    }

    /// How many call identities are remembered so that a call is audited
    /// once: room for everything the queue and the workers can hold, and as
    /// much again that has been resolved.
    fn known_capacity(&self) -> usize {
        self.config
            .max_items
            .saturating_add(self.config.max_in_flight)
            .saturating_mul(2)
    }

    fn remember(&mut self, id: SampleId) {
        self.known.insert(id);
        self.known_order.push_back(id);
        while self.known_order.len() > self.known_capacity() {
            if let Some(oldest) = self.known_order.pop_front() {
                self.known.remove(&oldest);
            }
        }
    }

    fn release_tenant(&mut self, tenant: &Namespace) {
        if let Some(count) = self.per_tenant.get_mut(tenant) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_tenant.remove(tenant);
            }
        }
    }

    /// Drops what has waited past the age limit, in the queue and with
    /// workers.
    fn expire(&mut self, now: Duration) {
        while let Some(front) = self.queue.front() {
            if now.saturating_sub(front.queued_at) < self.config.max_age {
                break;
            }
            if let Some(gone) = self.queue.pop_front() {
                self.release_tenant(&gone.tenant);
                self.measurement.expired();
            }
        }
        let max_age = self.config.max_age;
        let stale: Vec<SampleId> = self
            .in_flight
            .iter()
            .filter(|(_, taken_at)| now.saturating_sub(**taken_at) >= max_age)
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            if self.in_flight.remove(&id).is_some() {
                self.measurement.unanswered();
            }
        }
    }

    /// Offers a selected call at `now`. Never blocks and never fails the
    /// call: a call that does not fit is dropped and counted.
    pub fn offer(&mut self, now: Duration, tenant: &Namespace, id: SampleId, payload: T) -> Offer {
        let now = self.observe(now);
        self.expire(now);
        if self.known.contains(&id) {
            return Offer::Duplicate;
        }
        self.measurement.selected();
        let held = self.per_tenant.get(tenant).copied().unwrap_or(0);
        if held >= self.config.max_per_tenant {
            self.measurement.dropped_tenant();
            return Offer::TenantFull;
        }
        if self.queue.len() >= self.config.max_items {
            self.measurement.dropped_full();
            return Offer::QueueFull;
        }
        self.per_tenant
            .insert(tenant.clone(), held.saturating_add(1));
        self.remember(id);
        self.queue.push_back(Queued {
            id,
            tenant: tenant.clone(),
            payload,
            queued_at: now,
        });
        Offer::Queued
    }

    /// Takes the oldest waiting call for a worker, or `None` when there is
    /// none or the workers already hold as many as they may.
    pub fn take(&mut self, now: Duration) -> Option<Sampled<T>> {
        let now = self.observe(now);
        self.expire(now);
        if self.in_flight.len() >= self.config.max_in_flight {
            return None;
        }
        let queued = self.queue.pop_front()?;
        self.release_tenant(&queued.tenant);
        self.in_flight.insert(queued.id, now);
        Some(Sampled {
            id: queued.id,
            tenant: queued.tenant,
            payload: queued.payload,
        })
    }

    /// Records how the audit of `id` ended. Returns whether `id` was a call
    /// the queue had handed to a worker and not yet had resolved: a result
    /// for any other call is ignored, so a worker cannot add to the
    /// measurement a call that was never sampled, or one call twice.
    pub fn resolve(&mut self, id: &SampleId, resolution: Resolution) -> bool {
        if self.in_flight.remove(id).is_none() {
            return false;
        }
        match resolution {
            Resolution::Verdict(verdict) => self.measurement.verdict(verdict),
            Resolution::Unanswered => self.measurement.unanswered(),
        }
        true
    }
}

#[cfg(test)]
mod tests {
    //! Tests of what the integration tests cannot reach: the draw, which is
    //! private, and the bookkeeping inside the queue.

    use tatarus_crypto::{Secret, sha256};

    use super::*;

    fn key(seed: u8) -> HmacKey {
        HmacKey::from_secret(&Secret::new(&[seed; 32]))
    }

    fn call(n: u32) -> Sha256Digest {
        sha256(&n.to_be_bytes())
    }

    /// The draw for `call` under the key `seed`, from the construction this
    /// module documents: an HMAC over the domain and the call's digest.
    fn expected_draw(seed: u8, call: &Sha256Digest) -> u16 {
        draw_bps(&hmac_sha256_fields(
            &key(seed),
            &[SAMPLE_DOMAIN, call.as_bytes()],
        ))
    }

    fn decide_at(seed: u8, rate: u16, call: &Sha256Digest) -> SampleDecision {
        Sampler::new(key(seed), SampleRate::new(rate).unwrap()).decide(
            call,
            RouterMode::DeepOnRisk,
            &RoutingDecision::FastPathOnly,
            InspectionAction::Pass,
        )
    }

    #[test]
    fn the_draw_spans_zero_to_9999() {
        assert_eq!(draw_bps(&[0x00; 32]), 0);
        assert_eq!(draw_bps(&[0xFF; 32]), 9_999);
        let mut half = [0u8; 32];
        half[0] = 0x80;
        assert_eq!(draw_bps(&half), 5_000);
        // Only the first eight bytes are read, as a big-endian number.
        let mut tail = [0xFFu8; 32];
        tail[..8].fill(0);
        assert_eq!(draw_bps(&tail), 0);
        let mut last = [0u8; 32];
        last[7] = 1;
        assert_eq!(draw_bps(&last), 0);
        last[..7].fill(0xFF);
        assert_eq!(draw_bps(&last), 9_999);
    }

    #[test]
    fn a_call_is_selected_when_its_draw_is_below_the_rate_and_not_when_it_equals_it() {
        let mut checked = 0u32;
        for n in 0..4_000u32 {
            let call = call(n);
            let draw = expected_draw(3, &call);
            if draw == 0 {
                continue;
            }
            assert_eq!(decide_at(3, draw, &call), SampleDecision::Skipped, "{n}");
            assert_eq!(
                decide_at(3, draw.saturating_add(1), &call),
                SampleDecision::Selected(SampleId(call)),
                "{n}"
            );
            checked = checked.saturating_add(1);
        }
        assert!(checked > 3_900, "{checked}");
    }

    #[test]
    fn the_draw_is_the_keyed_hash_of_the_domain_and_the_call() {
        // Selection at one rate for many calls is fully determined by the
        // documented construction, so a change to it (another domain, no
        // domain, another key use) changes which calls are sampled.
        for n in 0..500u32 {
            let call = call(n);
            let draw = expected_draw(9, &call);
            let selected = matches!(decide_at(9, 5_000, &call), SampleDecision::Selected(_));
            assert_eq!(selected, draw < 5_000, "{n}");
        }
    }

    #[test]
    fn a_tenant_with_nothing_queued_is_not_remembered() {
        let config = QueueConfig::new(10, 5, 10, Duration::from_secs(60)).unwrap();
        let mut queue: SampleQueue<()> = SampleQueue::new(config);
        let tenant = Namespace::parse("acme").unwrap();
        for n in 0..3u32 {
            let offer = queue.offer(Duration::ZERO, &tenant, SampleId(call(n)), ());
            assert_eq!(offer, Offer::Queued);
        }
        assert_eq!(queue.per_tenant.len(), 1);
        while queue.take(Duration::ZERO).is_some() {}
        assert!(queue.per_tenant.is_empty());

        // A call that waits out its age limit in the queue releases its tenant
        // too, so a tenant that stops sending is not kept in the map.
        let offer = queue.offer(Duration::from_secs(1), &tenant, SampleId(call(9)), ());
        assert_eq!(offer, Offer::Queued);
        assert_eq!(queue.per_tenant.len(), 1);
        assert!(queue.take(Duration::from_secs(61)).is_none());
        assert!(queue.per_tenant.is_empty());
    }
}
