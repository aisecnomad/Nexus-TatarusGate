//! How fast one caller may ask the service to mint.
//!
//! # What it is for
//!
//! Every mint is made under the service's one lock and waits for its record on the Receipt WAL.
//! A workload on an endpoint's allowlist that asks as fast as it can takes both from every other
//! caller, and an edge initiator that does so opens trees for as long as it likes. A tree's own
//! budgets bound what is done inside it. Nothing bounded what one caller does across trees.
//!
//! Each caller therefore has an allowance for the mints it asks for. A request over it is refused
//! with `rate_limited` and the time to wait, before its body is read and before it takes a turn at
//! the lock.
//!
//! # Who is charged
//!
//! The workload that connected: the SPIFFE ID and the pod of the certificate it proved in the
//! handshake. Nothing a body says is charged. A body can name an agent, a tenant or a tree, and
//! an allowance that a body could name is one that any caller could spend for somebody else.
//!
//! The allowance depends on what the signed catalog says the caller is: an edge initiator
//! opening trees, an agent exchanging and renewing for itself, or a forwarding gateway doing so
//! for the agents behind it. A workload that is both an edge initiator and one of the other two
//! has an allowance for each. One that is both a forwarding gateway and an agent is limited as a
//! gateway.
//!
//! # What is charged
//!
//! One request, when it is admitted, whatever becomes of it. A request that is then refused, shed
//! or withheld stays charged: it made the service work, and an allowance that only counted
//! successes would not bound a caller whose requests all fail.
//!
//! # The allowance
//!
//! A token bucket ([`Allowance`]): it holds `burst` requests when full and gains `per_minute`
//! requests a minute. The arithmetic is in whole numbers of a small unit, so a bucket gains
//! exactly what its rate says and never a rounding of it. Time is the process's monotonic clock:
//! a step of the wall clock neither refills a bucket nor stalls one.
//!
//! # What it holds
//!
//! One entry for each caller that has asked and whose bucket is not full, keyed by a SHA-256
//! digest of its identity, so an entry is the same size whatever the length of a name. A caller
//! with no entry is one with a full bucket, so an entry whose bucket has filled again can be
//! forgotten without changing any answer, and that is the only way one is forgotten.
//!
//! The table holds at most [`MAX_CALLERS`] entries. When it is full and a caller that is not in it
//! asks, the full buckets are forgotten, at most once in [`SWEEP_EVERY`]. If there is still no
//! room the caller is refused (`overloaded`): the alternative would serve it unmetered. Entries
//! are made only for workloads the catalog names, after the allowlist, so filling the table takes
//! that many certified pods of allowlisted workloads all asking within the time a bucket takes to
//! fill.
//!
//! # What it does not do
//!
//! The state is this process's, in memory. A restart forgets it, and two replicas each give a
//! caller its allowance. See `TD2` in `docs/kernel/known-limits.md`.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tatarus_core::{PodUid, Sha256Digest, SpiffeId};
use tatarus_crypto::{frame_fields, sha256};
use tatarus_net::PeerIdentity;

/// How many callers the table holds at most. An entry is a digest and two numbers, so the table
/// is a few megabytes when it is full.
pub const MAX_CALLERS: usize = 65_536;

/// How often, at most, a full table is searched for callers to forget. The search reads every
/// entry under the table's lock, so a caller that keeps the table full cannot make it run for
/// each of its requests.
pub const SWEEP_EVERY: Duration = Duration::from_secs(1);

/// What one request costs a bucket, in the unit the arithmetic is done in: the microseconds in a
/// minute. A bucket then gains exactly `per_minute` units each microsecond.
const UNITS_PER_REQUEST: u64 = 60_000_000;

const MICROS_PER_SECOND: u64 = 1_000_000;

/// An allowance: how many requests a caller may make at once, and how fast it earns more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allowance {
    burst: NonZeroU32,
    per_minute: NonZeroU32,
}

/// An allowance that cannot be used: a number is zero or over its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "an allowance needs a burst of 1 to {max_burst} and a rate of 1 to {max_per_minute} a minute",
    max_burst = Allowance::MAX_BURST,
    max_per_minute = Allowance::MAX_PER_MINUTE
)]
pub struct InvalidAllowance;

impl Allowance {
    /// The largest burst an allowance may have.
    pub const MAX_BURST: u32 = 100_000;

    /// The fastest rate an allowance may have: 100,000 requests a second.
    pub const MAX_PER_MINUTE: u32 = 6_000_000;

    /// An allowance of `burst` requests at once and `per_minute` more each minute.
    ///
    /// There is no allowance of zero and none without a limit. An endpoint that should serve
    /// nobody is one whose allowlist is empty, and a caller that should not be limited is given a
    /// rate above what the service can mint.
    ///
    /// # Errors
    /// [`InvalidAllowance`] when either number is zero or over its limit.
    pub const fn new(burst: u32, per_minute: u32) -> Result<Self, InvalidAllowance> {
        if burst > Self::MAX_BURST || per_minute > Self::MAX_PER_MINUTE {
            return Err(InvalidAllowance);
        }
        match (NonZeroU32::new(burst), NonZeroU32::new(per_minute)) {
            (Some(burst), Some(per_minute)) => Ok(Self { burst, per_minute }),
            _ => Err(InvalidAllowance),
        }
    }

    /// How many requests a full bucket holds.
    #[must_use]
    pub const fn burst(self) -> u32 {
        self.burst.get()
    }

    /// How many requests a bucket gains in a minute.
    #[must_use]
    pub const fn per_minute(self) -> u32 {
        self.per_minute.get()
    }

    /// What a full bucket holds, in units. At most `100_000 * 60_000_000`, far inside a `u64`.
    fn capacity(self) -> u64 {
        u64::from(self.burst.get()).saturating_mul(UNITS_PER_REQUEST)
    }

    /// What a bucket gains each microsecond, in units.
    fn rate(self) -> u64 {
        u64::from(self.per_minute.get())
    }
}

/// The allowance of each kind of caller.
///
/// The defaults are not measured against a deployment. They are set so that one caller at its
/// limit leaves most of the service to the others, and an operator is expected to set them from
/// the mint rates the Receipt WAL shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionLimits {
    /// An edge initiator opening trees (`POST /v1/token/root` and the federated root).
    pub edge: Allowance,
    /// An agent exchanging and renewing for itself.
    pub agent: Allowance,
    /// A forwarding gateway exchanging and renewing for the agents behind it.
    pub gateway: Allowance,
}

impl AdmissionLimits {
    /// The default for an edge initiator: 100 trees at once and 10 a second after that. A tree
    /// lives at most eight hours, so one edge pod at this limit holds at most 288,100 trees open.
    pub const DEFAULT_EDGE: Allowance = allowance(100, 600);

    /// The default for an agent: 100 mints at once and 50 a second after that.
    pub const DEFAULT_AGENT: Allowance = allowance(100, 3_000);

    /// The default for a forwarding gateway: 2,000 mints at once and 1,000 a second after that,
    /// for every agent behind one gateway pod together.
    pub const DEFAULT_GATEWAY: Allowance = allowance(2_000, 60_000);

    const fn of(&self, class: Class) -> Allowance {
        match class {
            Class::Edge => self.edge,
            Class::Agent => self.agent,
            Class::Gateway => self.gateway,
        }
    }
}

impl Default for AdmissionLimits {
    fn default() -> Self {
        Self {
            edge: Self::DEFAULT_EDGE,
            agent: Self::DEFAULT_AGENT,
            gateway: Self::DEFAULT_GATEWAY,
        }
    }
}

/// An allowance from numbers written in this file. One that was out of range would become the
/// smallest allowance there is, which limits more and not less, and the test of the documented
/// numbers would fail.
const fn allowance(burst: u32, per_minute: u32) -> Allowance {
    match Allowance::new(burst, per_minute) {
        Ok(allowance) => allowance,
        Err(InvalidAllowance) => Allowance {
            burst: NonZeroU32::MIN,
            per_minute: NonZeroU32::MIN,
        },
    }
}

/// What the signed catalog says a caller of a minting route is. It chooses the allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Class {
    /// An edge initiator, on a route that opens a tree.
    Edge,
    /// A registered agent, on a route that exchanges or renews.
    Agent,
    /// A forwarding gateway, on a route that exchanges or renews.
    Gateway,
}

/// What became of a request that asked to be admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Charge {
    /// It is within the caller's allowance and has been charged to it.
    Admitted,
    /// The allowance is spent. It holds one request again after this many seconds, rounded up.
    Spent {
        /// Whole seconds, at least 1 and at most 60.
        retry_after_secs: u32,
    },
    /// The table holds as many callers as it may, and this one is not among them.
    Crowded,
}

/// What a caller has left, and when that was so.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// In units, of which a request costs [`UNITS_PER_REQUEST`].
    left: u64,
    /// In microseconds since the table was made.
    at: u64,
}

impl Bucket {
    /// What the bucket holds at `now`: what it held, and what it has gained since, up to full.
    fn left_at(self, allowance: Allowance, now: u64) -> u64 {
        // A product too large for a `u64` is far more than any bucket holds, so saturating
        // gives the same answer as the exact number would.
        let gained = now.saturating_sub(self.at).saturating_mul(allowance.rate());
        self.left.saturating_add(gained).min(allowance.capacity())
    }
}

/// The callers whose buckets are not full.
struct Table {
    buckets: HashMap<(Class, Sha256Digest), Bucket>,
    /// When the table was last searched for callers to forget, if it has been.
    swept_at: Option<u64>,
}

/// Decides which requests to mint are admitted.
pub(crate) struct Admission {
    started: Instant,
    limits: AdmissionLimits,
    max_callers: usize,
    table: Mutex<Table>,
}

impl Admission {
    pub(crate) fn new(limits: AdmissionLimits) -> Self {
        Self::holding(limits, MAX_CALLERS)
    }

    /// A limiter whose table holds at most `max_callers`.
    fn holding(limits: AdmissionLimits, max_callers: usize) -> Self {
        Self {
            started: Instant::now(),
            limits,
            max_callers,
            table: Mutex::new(Table {
                buckets: HashMap::new(),
                swept_at: None,
            }),
        }
    }

    /// Charges one request to `peer`'s allowance as a `class`, if it has one left.
    pub(crate) fn charge(&self, class: Class, peer: &PeerIdentity) -> Charge {
        let now = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.charge_at(class, caller_key(peer.spiffe_id(), peer.pod_uid()), now)
    }

    fn charge_at(&self, class: Class, caller: Sha256Digest, now: u64) -> Charge {
        let allowance = self.limits.of(class);
        // The state is plain numbers and nothing below panics, so a poisoned lock holds a
        // table that is whole.
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(bucket) = table.buckets.get_mut(&(class, caller)) {
            let left = bucket.left_at(allowance, now);
            // The clock is monotonic. Keeping the later time means that a `now` that was
            // somehow earlier could not be used to gain the same microseconds twice.
            let at = bucket.at.max(now);
            return match left.checked_sub(UNITS_PER_REQUEST) {
                Some(rest) => {
                    *bucket = Bucket { left: rest, at };
                    Charge::Admitted
                }
                None => {
                    *bucket = Bucket { left, at };
                    Charge::Spent {
                        retry_after_secs: wait_secs(left, allowance),
                    }
                }
            };
        }
        if table.buckets.len() >= self.max_callers {
            table.forget_full_buckets(&self.limits, now);
            if table.buckets.len() >= self.max_callers {
                return Charge::Crowded;
            }
        }
        // A caller with no entry has a full bucket, and a full bucket holds at least one
        // request: an allowance has no burst of zero.
        table.buckets.insert(
            (class, caller),
            Bucket {
                left: allowance.capacity().saturating_sub(UNITS_PER_REQUEST),
                at: now,
            },
        );
        Charge::Admitted
    }

    /// How many callers the table holds.
    #[cfg(test)]
    fn callers(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .buckets
            .len()
    }
}

impl Table {
    /// Forgets every caller whose bucket is full at `now`, unless the table was searched less
    /// than [`SWEEP_EVERY`] ago.
    ///
    /// A caller that is not in the table is charged as one with a full bucket, so forgetting
    /// these changes no answer. A bucket that is not full is never forgotten: its caller would
    /// come back with its whole allowance.
    fn forget_full_buckets(&mut self, limits: &AdmissionLimits, now: u64) {
        let every = u64::try_from(SWEEP_EVERY.as_micros()).unwrap_or(u64::MAX);
        if self
            .swept_at
            .is_some_and(|at| now.saturating_sub(at) < every)
        {
            return;
        }
        self.swept_at = Some(now);
        self.buckets.retain(|(class, _), bucket| {
            let allowance = limits.of(*class);
            bucket.left_at(allowance, now) < allowance.capacity()
        });
    }
}

impl std::fmt::Debug for Admission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admission")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// How long until a bucket that holds `left`, which is less than one request, holds one: whole
/// seconds, rounded up, and at least one. The slowest allowance earns a request a minute, so
/// this is at most 60.
fn wait_secs(left: u64, allowance: Allowance) -> u32 {
    let short = UNITS_PER_REQUEST.saturating_sub(left);
    let micros = ceil_div(short, allowance.per_minute);
    let secs = micros
        .saturating_add(MICROS_PER_SECOND.saturating_sub(1))
        .checked_div(MICROS_PER_SECOND)
        .unwrap_or(u64::MAX)
        .max(1);
    u32::try_from(secs).unwrap_or(u32::MAX)
}

/// `amount / by`, rounded up.
fn ceil_div(amount: u64, by: NonZeroU32) -> u64 {
    let by = u64::from(by.get());
    amount
        .saturating_add(by.saturating_sub(1))
        .checked_div(by)
        .unwrap_or(u64::MAX)
}

/// The key a caller's bucket is kept under: a digest of its SPIFFE ID and its pod, each framed
/// with its length, and a mark that says whether the certificate named a pod at all, so that no
/// two callers share a key.
fn caller_key(spiffe_id: &SpiffeId, pod: Option<&PodUid>) -> Sha256Digest {
    let (named, pod) = match pod {
        Some(pod) => (&[1_u8][..], pod.as_str().as_bytes()),
        None => (&[0_u8][..], &[][..]),
    };
    sha256(&frame_fields(&[spiffe_id.as_str().as_bytes(), named, pod]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = MICROS_PER_SECOND;
    const MINUTE: u64 = 60 * SECOND;

    fn limits(burst: u32, per_minute: u32) -> AdmissionLimits {
        let allowance = Allowance::new(burst, per_minute).unwrap();
        AdmissionLimits {
            edge: allowance,
            agent: allowance,
            gateway: allowance,
        }
    }

    fn caller(name: &str, pod: Option<&str>) -> Sha256Digest {
        let id = SpiffeId::parse(&format!("spiffe://example.org/ns/agents/sa/{name}")).unwrap();
        let pod = pod.map(|pod| PodUid::parse(pod).unwrap());
        caller_key(&id, pod.as_ref())
    }

    const POD_A: &str = "11111111-1111-4111-8111-111111111111";
    const POD_B: &str = "22222222-2222-4222-8222-222222222222";

    fn spent(retry_after_secs: u32) -> Charge {
        Charge::Spent { retry_after_secs }
    }

    #[test]
    fn a_caller_gets_its_burst_and_then_is_refused() {
        let admission = Admission::new(limits(3, 60));
        let who = caller("one", Some(POD_A));
        for n in 1..=3 {
            assert_eq!(
                admission.charge_at(Class::Agent, who, 0),
                Charge::Admitted,
                "request {n}"
            );
        }
        // One request a second: the next is a second away.
        assert_eq!(admission.charge_at(Class::Agent, who, 0), spent(1));
        assert_eq!(admission.charge_at(Class::Agent, who, 0), spent(1));
    }

    #[test]
    fn a_bucket_gains_exactly_its_rate() {
        // 60 a minute is one a second.
        let admission = Admission::new(limits(1, 60));
        let who = caller("one", Some(POD_A));
        assert_eq!(admission.charge_at(Class::Agent, who, 0), Charge::Admitted);
        // One microsecond short of a second is not a request.
        assert_eq!(admission.charge_at(Class::Agent, who, SECOND - 1), spent(1));
        // Being refused cost nothing: at the second the request is there.
        assert_eq!(
            admission.charge_at(Class::Agent, who, SECOND),
            Charge::Admitted
        );
        assert_eq!(admission.charge_at(Class::Agent, who, SECOND), spent(1));
        // Many refusals later it has gained what the time gave it and no less.
        for step in 1..1_000_u64 {
            assert_eq!(
                admission.charge_at(Class::Agent, who, SECOND + step * 1_000),
                spent(1),
                "at {step} ms"
            );
        }
        assert_eq!(
            admission.charge_at(Class::Agent, who, 2 * SECOND),
            Charge::Admitted
        );
    }

    #[test]
    fn a_bucket_never_holds_more_than_its_burst() {
        let admission = Admission::new(limits(2, 60));
        let who = caller("one", Some(POD_A));
        assert_eq!(admission.charge_at(Class::Agent, who, 0), Charge::Admitted);
        // A day later it holds two, not a day's worth.
        let later = 24 * 60 * MINUTE;
        assert_eq!(
            admission.charge_at(Class::Agent, who, later),
            Charge::Admitted
        );
        assert_eq!(
            admission.charge_at(Class::Agent, who, later),
            Charge::Admitted
        );
        assert_eq!(admission.charge_at(Class::Agent, who, later), spent(1));
        // The longest time the clock can say changes nothing.
        assert_eq!(
            admission.charge_at(Class::Agent, who, u64::MAX),
            Charge::Admitted
        );
        assert_eq!(
            admission.charge_at(Class::Agent, who, u64::MAX),
            Charge::Admitted
        );
        assert_eq!(admission.charge_at(Class::Agent, who, u64::MAX), spent(1));
    }

    #[test]
    fn the_wait_is_the_time_to_the_next_request_rounded_up() {
        // One a minute: the slowest allowance there is.
        let admission = Admission::new(limits(1, 1));
        let who = caller("one", Some(POD_A));
        assert_eq!(admission.charge_at(Class::Agent, who, 0), Charge::Admitted);
        assert_eq!(admission.charge_at(Class::Agent, who, 0), spent(60));
        assert_eq!(admission.charge_at(Class::Agent, who, 1), spent(60));
        assert_eq!(admission.charge_at(Class::Agent, who, SECOND), spent(59));
        assert_eq!(
            admission.charge_at(Class::Agent, who, 59 * SECOND),
            spent(1)
        );
        // With a microsecond to go the answer is still a second, and never none.
        assert_eq!(admission.charge_at(Class::Agent, who, MINUTE - 1), spent(1));
        assert_eq!(
            admission.charge_at(Class::Agent, who, MINUTE),
            Charge::Admitted
        );

        // A rate that does not divide a minute: at 7 a minute a request is 8,571,428 and 4/7
        // microseconds away. After 571,428 of them it is 8,000,000 and 4/7 away, which is more
        // than eight seconds, so the answer is nine: a caller told eight would come too soon.
        let admission = Admission::new(limits(1, 7));
        assert_eq!(admission.charge_at(Class::Agent, who, 0), Charge::Admitted);
        assert_eq!(admission.charge_at(Class::Agent, who, 571_428), spent(9));
        assert_eq!(admission.charge_at(Class::Agent, who, 571_429), spent(8));
        assert_eq!(admission.charge_at(Class::Agent, who, 8_571_428), spent(1));
        assert_eq!(
            admission.charge_at(Class::Agent, who, 8_571_429),
            Charge::Admitted
        );

        // The fastest: a request is ten microseconds away, and the answer is a whole second.
        let admission = Admission::new(limits(1, Allowance::MAX_PER_MINUTE));
        assert_eq!(admission.charge_at(Class::Agent, who, 0), Charge::Admitted);
        assert_eq!(admission.charge_at(Class::Agent, who, 0), spent(1));
        assert_eq!(admission.charge_at(Class::Agent, who, 9), spent(1));
        assert_eq!(admission.charge_at(Class::Agent, who, 10), Charge::Admitted);
    }

    #[test]
    fn a_clock_that_went_back_gives_nothing() {
        let admission = Admission::new(limits(1, 60));
        let who = caller("one", Some(POD_A));
        assert_eq!(
            admission.charge_at(Class::Agent, who, 10 * SECOND),
            Charge::Admitted
        );
        // An earlier time gains nothing, and does not move the bucket's time back: the second
        // that follows is counted once.
        assert_eq!(admission.charge_at(Class::Agent, who, 0), spent(1));
        assert_eq!(
            admission.charge_at(Class::Agent, who, 10 * SECOND + SECOND - 1),
            spent(1)
        );
        assert_eq!(
            admission.charge_at(Class::Agent, who, 11 * SECOND),
            Charge::Admitted
        );
    }

    #[test]
    fn one_caller_at_its_limit_takes_nothing_from_another() {
        let admission = Admission::new(limits(2, 60));
        let noisy = caller("noisy", Some(POD_A));
        for _ in 0..1_000 {
            admission.charge_at(Class::Agent, noisy, 0);
        }
        assert_eq!(admission.charge_at(Class::Agent, noisy, 0), spent(1));
        // Another workload, the same workload in another pod, and the same workload whose
        // certificate names no pod are each somebody else.
        for other in [
            caller("quiet", Some(POD_A)),
            caller("noisy", Some(POD_B)),
            caller("noisy", None),
        ] {
            assert_eq!(
                admission.charge_at(Class::Agent, other, 0),
                Charge::Admitted
            );
            assert_eq!(
                admission.charge_at(Class::Agent, other, 0),
                Charge::Admitted
            );
            assert_eq!(admission.charge_at(Class::Agent, other, 0), spent(1));
        }
    }

    #[test]
    fn a_name_that_runs_into_the_pod_is_not_another_callers_key() {
        // Without the framing, `a` + `bc` and `ab` + `c` would be one input.
        let id = |name: &str| {
            SpiffeId::parse(&format!("spiffe://example.org/ns/agents/sa/{name}")).unwrap()
        };
        let pod = |text: &str| PodUid::parse(text).unwrap();
        let long = id("agent-11111111");
        let short = id("agent-1111111");
        assert_ne!(
            caller_key(&long, Some(&pod("1-1111-4111-8111-111111111111"))),
            caller_key(&short, Some(&pod("11-1111-4111-8111-111111111111")))
        );
    }

    #[test]
    fn each_class_has_its_own_allowance_and_its_own_bucket() {
        let one = |burst| Allowance::new(burst, 1).unwrap();
        let admission = Admission::new(AdmissionLimits {
            edge: one(1),
            agent: one(2),
            gateway: one(3),
        });
        let who = caller("both", Some(POD_A));
        for (class, burst) in [(Class::Edge, 1), (Class::Agent, 2), (Class::Gateway, 3)] {
            for n in 1..=burst {
                assert_eq!(
                    admission.charge_at(class, who, 0),
                    Charge::Admitted,
                    "{class:?} request {n}"
                );
            }
            assert_eq!(admission.charge_at(class, who, 0), spent(60), "{class:?}");
        }
    }

    #[test]
    fn a_full_table_refuses_a_new_caller_and_keeps_serving_the_ones_it_holds() {
        let admission = Admission::holding(limits(2, 1), 3);
        let held: Vec<_> = ["a", "b", "c"]
            .into_iter()
            .map(|name| caller(name, Some(POD_A)))
            .collect();
        for who in &held {
            assert_eq!(admission.charge_at(Class::Agent, *who, 0), Charge::Admitted);
        }
        let late = caller("late", Some(POD_A));
        assert_eq!(admission.charge_at(Class::Agent, late, 0), Charge::Crowded);
        assert_eq!(admission.callers(), 3);
        // A caller that is in the table is served from its own bucket as before.
        for who in &held {
            assert_eq!(admission.charge_at(Class::Agent, *who, 1), Charge::Admitted);
            assert_eq!(admission.charge_at(Class::Agent, *who, 1), spent(60));
        }
        // Being refused made no entry: the newcomer is still not in it.
        assert_eq!(admission.charge_at(Class::Agent, late, 2), Charge::Crowded);
        assert_eq!(admission.callers(), 3);
    }

    #[test]
    fn a_full_table_forgets_only_the_callers_whose_buckets_are_full_again() {
        let admission = Admission::holding(limits(1, 60), 2);
        let early = caller("early", Some(POD_A));
        let recent = caller("recent", Some(POD_A));
        let late = caller("late", Some(POD_A));
        assert_eq!(
            admission.charge_at(Class::Agent, early, 0),
            Charge::Admitted
        );
        // `recent` spends its request half a second before the newcomer arrives.
        let then = 10 * SECOND;
        assert_eq!(
            admission.charge_at(Class::Agent, recent, then),
            Charge::Admitted
        );
        let now = then + SECOND / 2;
        assert_eq!(
            admission.charge_at(Class::Agent, late, now),
            Charge::Admitted
        );
        // `early` was full again and was forgotten; it is charged as the full bucket it was.
        // `recent` was not: had it been forgotten it would have its request back.
        assert_eq!(admission.charge_at(Class::Agent, recent, now), spent(1));
        assert_eq!(admission.callers(), 2);
    }

    #[test]
    fn forgetting_a_caller_changes_no_answer() {
        // Two limiters are asked the same things. One has room for every caller. The other
        // has room for two of the four, so it forgets callers, and refuses a newcomer when
        // neither bucket it holds is full. A request the second refuses for want of room is not
        // put to the first, so both have charged the same requests, and from then on they must
        // give the same answers: a forgotten caller is charged as the full bucket it was.
        let roomy = Admission::holding(limits(2, 60), 1_000);
        let tight = Admission::holding(limits(2, 60), 2);
        let names = ["a", "b", "c", "d"];
        let steps = [100_000_u64, 400_000, 1_300_000, 2_500_000];
        // A fixed sequence that looks irregular: who asks, and how long after the last request.
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % bound).unwrap_or(0)
        };
        let mut now = 0_u64;
        let (mut admitted, mut spent, mut crowded) = (0_u32, 0_u32, 0_u32);
        let mut seen = std::collections::HashSet::new();
        for round in 0..2_000_u32 {
            now += steps.get(next(4)).copied().unwrap_or(100_000);
            let name = names.get(next(4)).copied().unwrap_or("a");
            let who = caller(name, Some(POD_A));
            match tight.charge_at(Class::Agent, who, now) {
                Charge::Crowded => crowded += 1,
                narrow @ (Charge::Admitted | Charge::Spent { .. }) => {
                    assert_eq!(
                        narrow,
                        roomy.charge_at(Class::Agent, who, now),
                        "round {round}, caller {name}"
                    );
                    if narrow == Charge::Admitted {
                        admitted += 1;
                        seen.insert(name);
                    } else {
                        spent += 1;
                    }
                }
            }
            assert!(tight.callers() <= 2, "round {round}");
        }
        // The sequence reached every case: all four callers were served by a table of two, so
        // callers were forgotten; some requests were over an allowance; some found no room.
        assert_eq!(seen.len(), 4);
        assert!(admitted > 500, "{admitted} admitted");
        assert!(spent > 20, "{spent} over an allowance");
        assert!(crowded > 20, "{crowded} found no room");
    }

    #[test]
    fn a_full_table_is_searched_at_most_once_in_the_interval() {
        let admission = Admission::holding(limits(1, 60), 1);
        let first = caller("first", Some(POD_A));
        let second = caller("second", Some(POD_A));
        let third = caller("third", Some(POD_A));
        assert_eq!(
            admission.charge_at(Class::Agent, first, 0),
            Charge::Admitted
        );
        // The table is full of a bucket that is not: the search finds nothing to forget.
        let search = SECOND / 2;
        assert_eq!(
            admission.charge_at(Class::Agent, second, search),
            Charge::Crowded
        );
        // `first` is full again at one second, but the table was searched half a second ago.
        assert_eq!(
            admission.charge_at(Class::Agent, second, SECOND),
            Charge::Crowded
        );
        assert_eq!(
            admission.charge_at(Class::Agent, second, search + SECOND - 1),
            Charge::Crowded
        );
        // A full interval after that search it is searched again, and there is room.
        assert_eq!(
            admission.charge_at(Class::Agent, second, search + SECOND),
            Charge::Admitted
        );
        assert_eq!(admission.callers(), 1);
        assert_eq!(
            admission.charge_at(Class::Agent, third, search + SECOND),
            Charge::Crowded
        );
    }

    #[test]
    fn an_allowance_is_never_zero_and_never_without_a_limit() {
        assert_eq!(Allowance::new(0, 60), Err(InvalidAllowance));
        assert_eq!(Allowance::new(60, 0), Err(InvalidAllowance));
        assert_eq!(
            Allowance::new(Allowance::MAX_BURST + 1, 60),
            Err(InvalidAllowance)
        );
        assert_eq!(
            Allowance::new(60, Allowance::MAX_PER_MINUTE + 1),
            Err(InvalidAllowance)
        );
        let largest = Allowance::new(Allowance::MAX_BURST, Allowance::MAX_PER_MINUTE).unwrap();
        assert_eq!(largest.burst(), Allowance::MAX_BURST);
        assert_eq!(largest.per_minute(), Allowance::MAX_PER_MINUTE);
        // The largest bucket is counted exactly: its capacity is inside a `u64` with room.
        assert_eq!(
            largest.capacity(),
            u64::from(Allowance::MAX_BURST) * UNITS_PER_REQUEST
        );
    }

    #[test]
    fn the_largest_allowance_admits_its_burst_and_counts_time_exactly() {
        let admission = Admission::new(limits(Allowance::MAX_BURST, Allowance::MAX_PER_MINUTE));
        let who = caller("one", Some(POD_A));
        for n in 1..=Allowance::MAX_BURST {
            assert_eq!(
                admission.charge_at(Class::Gateway, who, 0),
                Charge::Admitted,
                "request {n}"
            );
        }
        assert_eq!(admission.charge_at(Class::Gateway, who, 0), spent(1));
        // 100,000 a second: a millisecond is worth 100 requests and no more.
        for n in 1..=100 {
            assert_eq!(
                admission.charge_at(Class::Gateway, who, 1_000),
                Charge::Admitted,
                "request {n}"
            );
        }
        assert_eq!(admission.charge_at(Class::Gateway, who, 1_000), spent(1));
    }

    #[test]
    fn the_defaults_are_the_documented_numbers() {
        let defaults = AdmissionLimits::default();
        assert_eq!(
            (defaults.edge.burst(), defaults.edge.per_minute()),
            (100, 600)
        );
        assert_eq!(
            (defaults.agent.burst(), defaults.agent.per_minute()),
            (100, 3_000)
        );
        assert_eq!(
            (defaults.gateway.burst(), defaults.gateway.per_minute()),
            (2_000, 60_000)
        );
        // What the documentation says one edge pod can hold open: its burst, and eight hours
        // at its rate.
        let eight_hours_in_minutes = 8 * 60;
        assert_eq!(
            defaults.edge.burst() + defaults.edge.per_minute() * eight_hours_in_minutes,
            288_100
        );
    }
}
