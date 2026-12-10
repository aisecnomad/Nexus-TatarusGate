//! Route-scoped rule exemptions: a per-route record of the team-level rules
//! that are not meant to apply on that route.
//!
//! Platform floor rules (owner `platform`) cannot be exempted.
//!
//! # What this module does not do
//!
//! Policy evaluation does not read a [`RouteExemptionIndex`]. Registering an
//! exemption changes no decision: every team rule still applies on every
//! route. The module is the record and its one guard, that a floor rule is
//! never in it.
//!
//! An exemption weakens policy, so the index is policy. Before evaluation
//! honours one, the index has to arrive the way policy does, in a signed
//! bundle, and a decision that relied on an exemption has to say so in its
//! receipt. Neither exists yet. [`RouteExemption::reason`] is free text for a
//! reader and is not kept by the index.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tatarus_core::{RouteId, RuleId};

/// Why an exemption cannot be registered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExemptionError {
    /// A platform floor rule can never be exempted: the floor exists so that
    /// no team can weaken it.
    #[error("platform floor rules cannot be exempted")]
    FloorRuleExempted,
}

/// A single route-to-rule exemption record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteExemption {
    /// The route this exemption applies to.
    pub route: RouteId,
    /// The team-level rules exempted on this route.
    pub exempt_rules: BTreeSet<RuleId>,
    /// Human-readable justification recorded for audit.
    pub reason: String,
}

/// Index of route-scoped rule exemptions.
///
/// Each entry maps one [`RouteId`] to the set of [`RuleId`]s that should not
/// apply when a request arrives on that route. Platform floor rules cannot
/// be added.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(into = "RouteExemptionIndexRaw")]
pub struct RouteExemptionIndex {
    entries: BTreeMap<RouteId, BTreeSet<RuleId>>,
}

#[derive(Serialize, Deserialize)]
struct RouteExemptionIndexRaw {
    entries: BTreeMap<RouteId, BTreeSet<RuleId>>,
}

impl From<RouteExemptionIndex> for RouteExemptionIndexRaw {
    fn from(idx: RouteExemptionIndex) -> Self {
        Self {
            entries: idx.entries,
        }
    }
}

impl TryFrom<RouteExemptionIndexRaw> for RouteExemptionIndex {
    type Error = ExemptionError;

    fn try_from(raw: RouteExemptionIndexRaw) -> Result<Self, ExemptionError> {
        for rules in raw.entries.values() {
            for rule in rules {
                if rule.is_platform() {
                    return Err(ExemptionError::FloorRuleExempted);
                }
            }
        }
        Ok(Self {
            entries: raw.entries,
        })
    }
}

impl<'de> serde::Deserialize<'de> for RouteExemptionIndex {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RouteExemptionIndexRaw::deserialize(deserializer)?;
        Self::try_from(raw).map_err(serde::de::Error::custom)
    }
}

impl RouteExemptionIndex {
    /// Creates an empty index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an exemption: `rule` will not apply on `route`.
    ///
    /// # Errors
    /// Returns [`ExemptionError::FloorRuleExempted`] if `rule` belongs to the
    /// platform floor.
    pub fn add_exemption(&mut self, route: RouteId, rule: RuleId) -> Result<(), ExemptionError> {
        if rule.is_platform() {
            return Err(ExemptionError::FloorRuleExempted);
        }
        self.entries.entry(route).or_default().insert(rule);
        Ok(())
    }

    /// Whether `rule` is exempted on `route`.
    #[must_use]
    pub fn is_exempt(&self, route: &RouteId, rule: &RuleId) -> bool {
        self.entries
            .get(route)
            .is_some_and(|rules| rules.contains(rule))
    }

    /// The set of rules exempted on `route`, or an empty set.
    #[must_use]
    pub fn exempted_rules(&self, route: &RouteId) -> &BTreeSet<RuleId> {
        static EMPTY: BTreeSet<RuleId> = BTreeSet::new();
        self.entries.get(route).unwrap_or(&EMPTY)
    }

    /// Iterates over every route that has at least one exemption.
    pub fn routes(&self) -> impl Iterator<Item = &RouteId> {
        self.entries.keys()
    }

    /// Total number of routes with exemptions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the index has no exemptions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes all exemptions for `route`, returning the removed set if any.
    pub fn remove_route(&mut self, route: &RouteId) -> Option<BTreeSet<RuleId>> {
        self.entries.remove(route)
    }

    /// Removes a single rule exemption from a route. Returns `true` if the
    /// rule was present and removed.
    pub fn remove_exemption(&mut self, route: &RouteId, rule: &RuleId) -> bool {
        if let Some(rules) = self.entries.get_mut(route) {
            let removed = rules.remove(rule);
            if rules.is_empty() {
                self.entries.remove(route);
            }
            removed
        } else {
            false
        }
    }

    /// Builds an index from a list of [`RouteExemption`] records.
    ///
    /// # Errors
    /// Returns [`ExemptionError::FloorRuleExempted`] on the first platform
    /// floor rule encountered.
    pub fn from_exemptions(exemptions: Vec<RouteExemption>) -> Result<Self, ExemptionError> {
        let mut index = Self::new();
        for exemption in exemptions {
            for rule in exemption.exempt_rules {
                index.add_exemption(exemption.route.clone(), rule)?;
            }
        }
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(s: &str) -> RouteId {
        RouteId::parse(s).expect("valid route id")
    }

    fn rule(s: &str) -> RuleId {
        RuleId::parse(s).expect("valid rule id")
    }

    #[test]
    fn empty_index() {
        let idx = RouteExemptionIndex::new();
        assert!(idx.is_empty());
        assert_eq!(idx.len(), 0);
        assert!(!idx.is_exempt(&route("api"), &rule("team-a::refunds-over-500")));
        assert!(idx.exempted_rules(&route("api")).is_empty());
        assert_eq!(idx.routes().count(), 0);
    }

    #[test]
    fn add_and_query_exemption() {
        let mut idx = RouteExemptionIndex::new();
        idx.add_exemption(route("checkout"), rule("team-a::refunds-over-500"))
            .expect("should succeed");
        assert!(!idx.is_empty());
        assert_eq!(idx.len(), 1);
        assert!(idx.is_exempt(&route("checkout"), &rule("team-a::refunds-over-500")));
        assert!(!idx.is_exempt(&route("checkout"), &rule("team-b::other-rule")));
        assert!(!idx.is_exempt(&route("api"), &rule("team-a::refunds-over-500")));
    }

    #[test]
    fn multiple_rules_per_route() {
        let mut idx = RouteExemptionIndex::new();
        idx.add_exemption(route("admin"), rule("team-a::rule-one"))
            .expect("ok");
        idx.add_exemption(route("admin"), rule("team-b::rule-two"))
            .expect("ok");
        assert_eq!(idx.len(), 1);
        assert_eq!(idx.exempted_rules(&route("admin")).len(), 2);
        assert!(idx.is_exempt(&route("admin"), &rule("team-a::rule-one")));
        assert!(idx.is_exempt(&route("admin"), &rule("team-b::rule-two")));
    }

    #[test]
    fn multiple_routes() {
        let mut idx = RouteExemptionIndex::new();
        idx.add_exemption(route("api"), rule("team-a::r1"))
            .expect("ok");
        idx.add_exemption(route("admin"), rule("team-a::r2"))
            .expect("ok");
        assert_eq!(idx.len(), 2);
        assert_eq!(idx.routes().count(), 2);
    }

    #[test]
    fn floor_rule_rejected() {
        let mut idx = RouteExemptionIndex::new();
        let err = idx
            .add_exemption(route("api"), rule("platform::deny-all"))
            .expect_err("floor rules must be rejected");
        assert_eq!(err, ExemptionError::FloorRuleExempted);
        assert!(idx.is_empty());
    }

    #[test]
    fn duplicate_add_is_idempotent() {
        let mut idx = RouteExemptionIndex::new();
        idx.add_exemption(route("api"), rule("team-a::r1"))
            .expect("ok");
        idx.add_exemption(route("api"), rule("team-a::r1"))
            .expect("ok");
        assert_eq!(idx.exempted_rules(&route("api")).len(), 1);
    }

    #[test]
    fn remove_exemption() {
        let mut idx = RouteExemptionIndex::new();
        idx.add_exemption(route("api"), rule("team-a::r1"))
            .expect("ok");
        idx.add_exemption(route("api"), rule("team-a::r2"))
            .expect("ok");
        assert!(idx.remove_exemption(&route("api"), &rule("team-a::r1")));
        assert!(!idx.is_exempt(&route("api"), &rule("team-a::r1")));
        assert!(idx.is_exempt(&route("api"), &rule("team-a::r2")));
        assert_eq!(idx.len(), 1);
    }

    #[test]
    fn remove_last_rule_removes_route() {
        let mut idx = RouteExemptionIndex::new();
        idx.add_exemption(route("api"), rule("team-a::r1"))
            .expect("ok");
        idx.remove_exemption(&route("api"), &rule("team-a::r1"));
        assert!(idx.is_empty());
    }

    #[test]
    fn remove_route_all() {
        let mut idx = RouteExemptionIndex::new();
        idx.add_exemption(route("api"), rule("team-a::r1"))
            .expect("ok");
        idx.add_exemption(route("api"), rule("team-a::r2"))
            .expect("ok");
        let removed = idx.remove_route(&route("api"));
        assert!(removed.is_some());
        assert_eq!(removed.expect("present").len(), 2);
        assert!(idx.is_empty());
    }

    #[test]
    fn remove_nonexistent_is_false() {
        let mut idx = RouteExemptionIndex::new();
        assert!(!idx.remove_exemption(&route("api"), &rule("team-a::r1")));
    }

    #[test]
    fn from_exemptions_success() {
        let exemptions = vec![
            RouteExemption {
                route: route("api"),
                exempt_rules: [rule("team-a::r1"), rule("team-b::r2")]
                    .into_iter()
                    .collect(),
                reason: "internal testing route".to_owned(),
            },
            RouteExemption {
                route: route("admin"),
                exempt_rules: [rule("team-c::r3")].into_iter().collect(),
                reason: "admin bypass".to_owned(),
            },
        ];
        let idx = RouteExemptionIndex::from_exemptions(exemptions).expect("ok");
        assert_eq!(idx.len(), 2);
        assert!(idx.is_exempt(&route("api"), &rule("team-a::r1")));
        assert!(idx.is_exempt(&route("admin"), &rule("team-c::r3")));
    }

    #[test]
    fn from_exemptions_rejects_floor() {
        let exemptions = vec![RouteExemption {
            route: route("api"),
            exempt_rules: [rule("platform::deny-all")].into_iter().collect(),
            reason: "should fail".to_owned(),
        }];
        let err = RouteExemptionIndex::from_exemptions(exemptions).expect_err("floor rejected");
        assert_eq!(err, ExemptionError::FloorRuleExempted);
    }

    #[test]
    fn serde_round_trip_index() {
        let mut idx = RouteExemptionIndex::new();
        idx.add_exemption(route("api"), rule("team-a::refunds-over-500"))
            .expect("ok");
        idx.add_exemption(route("admin"), rule("team-b::some-rule"))
            .expect("ok");
        let json = serde_json::to_string(&idx).expect("serialize");
        let deserialized: RouteExemptionIndex = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(idx, deserialized);
    }

    #[test]
    fn serde_round_trip_exemption() {
        let exemption = RouteExemption {
            route: route("checkout"),
            exempt_rules: [rule("team-a::r1"), rule("team-a::r2")]
                .into_iter()
                .collect(),
            reason: "staging environment".to_owned(),
        };
        let json = serde_json::to_string(&exemption).expect("serialize");
        let deserialized: RouteExemption = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(exemption, deserialized);
    }

    #[test]
    fn exempted_rules_returns_empty_for_unknown_route() {
        let idx = RouteExemptionIndex::new();
        let rules = idx.exempted_rules(&route("unknown"));
        assert!(rules.is_empty());
    }
}
