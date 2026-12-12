//! Eligibility of a tenant compliance reviewer. The register independently
//! enforces the number of reviewers, their distinctness and the approval age.

use std::collections::BTreeSet;
use std::fmt;
use tatarus_core::{Namespace, PersonId, UnixMillis};

use crate::hold::{Actor, Hold, HoldSpec};

/// Resolve an authenticated person's current compliance enrolment and
/// permission on this exact tenant and case. Return false on uncertainty.
pub trait HoldAuthority: Send + Sync + fmt::Debug {
    /// Whether this person may place the specified hold.
    fn may_place(
        &self,
        tenant: &Namespace,
        person: &PersonId,
        spec: &HoldSpec,
        now: UnixMillis,
    ) -> bool;

    /// Whether this person may vote to lift the specified hold.
    fn may_lift(&self, tenant: &Namespace, person: &PersonId, hold: &Hold, now: UnixMillis)
    -> bool;
}

/// Refuses every person when authority cannot be established.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DenyAll;

impl HoldAuthority for DenyAll {
    fn may_place(&self, _: &Namespace, _: &PersonId, _: &HoldSpec, _: UnixMillis) -> bool {
        false
    }
    fn may_lift(&self, _: &Namespace, _: &PersonId, _: &Hold, _: UnixMillis) -> bool {
        false
    }
}

/// A pinned tenant roster. Use a current directory implementation for
/// mutable membership. A person with more than one login has one person ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorAllowList {
    tenant: Namespace,
    people: BTreeSet<PersonId>,
}

impl ActorAllowList {
    /// Construct from approved enrolments. Workload identities are ineligible.
    #[must_use]
    pub fn new(tenant: Namespace, actors: impl IntoIterator<Item = Actor>) -> Self {
        let people = actors
            .into_iter()
            .filter_map(|actor| match actor {
                Actor::Person(person) => Some(person),
                Actor::Workload(_) => None,
            })
            .collect();
        Self { tenant, people }
    }

    /// Whether this person belongs to this tenant's roster.
    #[must_use]
    pub fn contains(&self, tenant: &Namespace, person: &PersonId) -> bool {
        &self.tenant == tenant && self.people.contains(person)
    }
}

impl HoldAuthority for ActorAllowList {
    fn may_place(
        &self,
        tenant: &Namespace,
        person: &PersonId,
        _: &HoldSpec,
        _: UnixMillis,
    ) -> bool {
        self.contains(tenant, person)
    }

    fn may_lift(&self, tenant: &Namespace, person: &PersonId, _: &Hold, _: UnixMillis) -> bool {
        self.contains(tenant, person)
    }
}
