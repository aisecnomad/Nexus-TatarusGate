//! What a tool does and how much an agent is trusted to do.
//!
//! These values come from the Registry, where security reviewers sign them.
//! They never come from the tool server: an MCP annotation such as
//! `readOnlyHint` is a hint from the party being governed, and policy does not
//! read it.
//!
//! Every type here has a defined reading for "not stated", and it is always the
//! dangerous one for a tool and the powerless one for an agent.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

/// The class of action a tool performs.
///
/// The first five classes are high-impact. A tool that falls in more than one
/// class is registered under each and carries the safeguards of all of them.
///
/// # Examples
///
/// ```
/// use tatarus_core::ActionClass;
///
/// assert!(ActionClass::CodeExecution.is_high_impact());
/// assert!(ActionClass::FinancialTransaction.is_high_impact());
/// assert!(!ActionClass::InternalRecord.is_high_impact());
///
/// assert_eq!(ActionClass::HIGH_IMPACT.len(), 5);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionClass {
    /// Shells, interpreters, build and CI jobs, generated code.
    CodeExecution,
    /// Payments, refunds, transfers, orders.
    FinancialTransaction,
    /// Reads and writes on production hosts and stores.
    ProductionFilesystem,
    /// Queries and changes on production databases.
    ProductionDatabase,
    /// E-mail, chat, webhooks, uploads, external models and partner agents.
    ExternalSink,
    /// Ordinary writes to internal business records. Not high-impact.
    InternalRecord,
}

impl ActionClass {
    /// The five high-impact classes.
    pub const HIGH_IMPACT: [Self; 5] = [
        Self::CodeExecution,
        Self::FinancialTransaction,
        Self::ProductionFilesystem,
        Self::ProductionDatabase,
        Self::ExternalSink,
    ];

    /// Whether a call in this class is high-impact: recorded as an intent
    /// before dispatch, refused on stale revocation state and refused on an
    /// evaluation key store.
    #[must_use]
    pub const fn is_high_impact(self) -> bool {
        !matches!(self, Self::InternalRecord)
    }

    /// The name used in the Registry, in policy and in receipts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CodeExecution => "code_execution",
            Self::FinancialTransaction => "financial_transaction",
            Self::ProductionFilesystem => "production_filesystem",
            Self::ProductionDatabase => "production_database",
            Self::ExternalSink => "external_sink",
            Self::InternalRecord => "internal_record",
        }
    }
}

impl fmt::Display for ActionClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The action classes of one tool.
///
/// The type cannot hold "no class". A tool that the Registry gives no class is
/// built with [`ActionClasses::most_dangerous`], which puts it in every
/// high-impact class.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<ActionClass>", into = "Vec<ActionClass>")]
pub struct ActionClasses(BTreeSet<ActionClass>);

impl ActionClasses {
    /// The classes of a tool that has none recorded: every high-impact class.
    #[must_use]
    pub fn most_dangerous() -> Self {
        Self(ActionClass::HIGH_IMPACT.into_iter().collect())
    }

    /// Builds the set from what the Registry recorded. `None`, or an empty
    /// list, is read as [`ActionClasses::most_dangerous`].
    #[must_use]
    pub fn from_recorded(recorded: Option<&[ActionClass]>) -> Self {
        match recorded {
            Some(classes) if !classes.is_empty() => Self(classes.iter().copied().collect()),
            _ => Self::most_dangerous(),
        }
    }

    /// Whether the tool is in the given class.
    #[must_use]
    pub fn contains(&self, class: ActionClass) -> bool {
        self.0.contains(&class)
    }

    /// Whether any of the tool's classes is high-impact.
    #[must_use]
    pub fn is_high_impact(&self) -> bool {
        self.0.iter().any(|c| c.is_high_impact())
    }

    /// The classes in a stable order.
    pub fn iter(&self) -> impl Iterator<Item = ActionClass> + '_ {
        self.0.iter().copied()
    }
}

impl TryFrom<Vec<ActionClass>> for ActionClasses {
    type Error = &'static str;
    fn try_from(v: Vec<ActionClass>) -> Result<Self, Self::Error> {
        if v.is_empty() {
            // An explicit empty list in a signed document is a mistake, and
            // reading it as "no safeguards" would be the dangerous reading.
            return Err(
                "action class list must not be empty; omit it to get every high-impact class",
            );
        }
        Ok(Self(v.into_iter().collect()))
    }
}

impl From<ActionClasses> for Vec<ActionClass> {
    fn from(v: ActionClasses) -> Self {
        v.0.into_iter().collect()
    }
}

/// What a call does to the state it touches.
///
/// The order is by danger: `ReadOnly < Additive < Destructive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Changes nothing.
    ReadOnly,
    /// Adds state without removing or overwriting any.
    Additive,
    /// Removes or overwrites state, or cannot be undone.
    Destructive,
}

impl Effect {
    /// The effect of a tool that has none recorded.
    pub const MOST_DANGEROUS: Self = Self::Destructive;

    /// Reads a recorded effect, taking "not recorded" as destructive.
    #[must_use]
    pub fn from_recorded(recorded: Option<Self>) -> Self {
        recorded.unwrap_or(Self::MOST_DANGEROUS)
    }

    /// Whether the call changes state.
    #[must_use]
    pub const fn is_write(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }

    /// The name used in the Registry, in policy and in receipts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Additive => "additive",
            Self::Destructive => "destructive",
        }
    }
}

impl fmt::Display for Effect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a call that the backend accepted before a kill may still run to its
/// effect after the kill.
///
/// A kill stops the platform from issuing authority, within the figures the
/// specification states ("Measuring the kill"): no token is minted for the
/// revoked identity at once in the cluster the kill was issued in and within the
/// cross-cluster figure elsewhere, and no dispatch intent is written for it past
/// the in-cluster figure at a connected gateway or the freshness ladder at a
/// stale one. None of those figures reaches work a backend has already accepted.
/// The reviewers declare per tool whether that is acceptable. Where it is not,
/// the backend has to check the revocation list in order with its commit
/// ([`RevocationCheck::OrderedWithCommit`]), or the call is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostKillExecution {
    /// An accepted call may finish after the kill: its effect is additive, reversible,
    /// or bounded in a way the reviewers accepted.
    Acceptable,
    /// An accepted call must not take effect after the kill.
    Unacceptable,
}

impl PostKillExecution {
    /// The reading of a tool that records nothing: an effect nobody said may outlive a
    /// kill may not.
    pub const MOST_DANGEROUS: Self = Self::Unacceptable;

    /// Reads a recorded value, taking "not recorded" as unacceptable.
    #[must_use]
    pub fn from_recorded(recorded: Option<Self>) -> Self {
        recorded.unwrap_or(Self::MOST_DANGEROUS)
    }

    /// The name used in the Registry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acceptable => "acceptable",
            Self::Unacceptable => "unacceptable",
        }
    }
}

impl fmt::Display for PostKillExecution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a backend checks the revocation list in order with its commit.
///
/// A backend that orders the check refuses to commit a call whose identity was
/// revoked before the commit, whatever the gateway saw when it dispatched. It is
/// what lets a tool whose post-kill execution is [`PostKillExecution::Unacceptable`]
/// be called at all. The protocol of the check is the backend's; the Registry
/// records only that the reviewers accepted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationCheck {
    /// The backend commits without consulting the revocation list, or consults it at
    /// a moment that is not ordered with the commit.
    NotOrdered,
    /// The backend checks the revocation list in order with its commit and refuses the
    /// commit for a revoked identity.
    OrderedWithCommit,
}

impl RevocationCheck {
    /// The reading of a backend that records nothing: a check nobody declared is not
    /// relied on.
    pub const WEAKEST: Self = Self::NotOrdered;

    /// Reads a recorded value, taking "not recorded" as not ordered.
    #[must_use]
    pub fn from_recorded(recorded: Option<Self>) -> Self {
        recorded.unwrap_or(Self::WEAKEST)
    }

    /// Whether the check is ordered with the commit.
    #[must_use]
    pub const fn is_ordered(self) -> bool {
        matches!(self, Self::OrderedWithCommit)
    }

    /// The name used in the Registry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotOrdered => "not_ordered",
            Self::OrderedWithCommit => "ordered_with_commit",
        }
    }
}

impl fmt::Display for RevocationCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How far a component is trusted: tiers 0 and 1 are internal, tier 2 is a
/// partner and tier 3 is untrusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct TrustTier(u8);

impl TrustTier {
    /// The tier of a component that has none recorded: untrusted.
    pub const UNTRUSTED: Self = Self(3);

    /// Builds a tier from its number.
    ///
    /// # Errors
    /// Returns an error for a number above 3.
    pub const fn new(tier: u8) -> Result<Self, &'static str> {
        if tier <= 3 {
            Ok(Self(tier))
        } else {
            Err("trust tier must be 0, 1, 2 or 3")
        }
    }

    /// Reads a recorded tier, taking "not recorded" as untrusted.
    #[must_use]
    pub fn from_recorded(recorded: Option<Self>) -> Self {
        recorded.unwrap_or(Self::UNTRUSTED)
    }

    /// The tier number, 0 to 3.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// Whether the component is internal (tier 0 or 1).
    #[must_use]
    pub const fn is_internal(self) -> bool {
        self.0 <= 1
    }
}

impl TryFrom<u8> for TrustTier {
    type Error = &'static str;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        Self::new(v)
    }
}

impl From<TrustTier> for u8 {
    fn from(v: TrustTier) -> u8 {
        v.0
    }
}

/// How much an agent may do on its own.
///
/// L1 and L2 may use read-only tools. L3 may also write within ownership
/// checks. L4 and L5 may also request destructive actions, which always need
/// approval. An AgentBOM requests a level and a security-owned policy grants
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AutonomyLevel {
    /// Read-only tools.
    L1,
    /// Read-only tools.
    L2,
    /// Also additive writes, inside record-ownership checks.
    L3,
    /// May also request destructive actions.
    L4,
    /// May also request destructive actions.
    L5,
}

impl AutonomyLevel {
    /// The level of an agent that has none granted: the lowest.
    pub const LOWEST: Self = Self::L1;

    /// Reads a granted level, taking "not granted" as the lowest.
    #[must_use]
    pub fn from_recorded(recorded: Option<Self>) -> Self {
        recorded.unwrap_or(Self::LOWEST)
    }

    /// The level as a number, 1 to 5, as policy reads it.
    #[must_use]
    pub const fn as_number(self) -> u8 {
        match self {
            Self::L1 => 1,
            Self::L2 => 2,
            Self::L3 => 3,
            Self::L4 => 4,
            Self::L5 => 5,
        }
    }

    /// The most dangerous effect an agent at this level may ask for. Asking is
    /// not getting: a destructive call still needs approval.
    #[must_use]
    pub const fn max_effect(self) -> Effect {
        match self {
            Self::L1 | Self::L2 => Effect::ReadOnly,
            Self::L3 => Effect::Additive,
            Self::L4 | Self::L5 => Effect::Destructive,
        }
    }

    /// Whether an agent at this level may ask for a call with this effect.
    #[must_use]
    pub fn may_request(self, effect: Effect) -> bool {
        effect <= self.max_effect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_with_no_class_is_in_every_high_impact_class() {
        for recorded in [None, Some(&[][..])] {
            let classes = ActionClasses::from_recorded(recorded);
            assert!(classes.is_high_impact());
            for class in ActionClass::HIGH_IMPACT {
                assert!(classes.contains(class), "{class}");
            }
            assert!(!classes.contains(ActionClass::InternalRecord));
        }
    }

    #[test]
    fn only_internal_record_is_not_high_impact() {
        assert!(!ActionClass::InternalRecord.is_high_impact());
        let internal = ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord]));
        assert!(!internal.is_high_impact());
        let both = ActionClasses::from_recorded(Some(&[
            ActionClass::InternalRecord,
            ActionClass::ExternalSink,
        ]));
        assert!(both.is_high_impact());
    }

    #[test]
    fn an_empty_class_list_does_not_deserialize() {
        assert!(ActionClasses::try_from(Vec::new()).is_err());
    }

    #[test]
    fn unknown_effect_is_destructive_and_unknown_agent_is_powerless() {
        assert_eq!(Effect::from_recorded(None), Effect::Destructive);
        assert_eq!(
            PostKillExecution::from_recorded(None),
            PostKillExecution::Unacceptable
        );
        assert_eq!(
            RevocationCheck::from_recorded(None),
            RevocationCheck::NotOrdered
        );
        assert!(!RevocationCheck::from_recorded(None).is_ordered());
        assert_eq!(AutonomyLevel::from_recorded(None), AutonomyLevel::L1);
        assert_eq!(TrustTier::from_recorded(None).get(), 3);
        assert!(TrustTier::new(4).is_err());
    }

    #[test]
    fn autonomy_bounds_the_effect_an_agent_may_request() {
        use AutonomyLevel::{L1, L2, L3, L4, L5};
        use Effect::{Additive, Destructive, ReadOnly};
        let table = [
            (L1, [true, false, false]),
            (L2, [true, false, false]),
            (L3, [true, true, false]),
            (L4, [true, true, true]),
            (L5, [true, true, true]),
        ];
        for (level, expected) in table {
            let got = [ReadOnly, Additive, Destructive].map(|e| level.may_request(e));
            assert_eq!(got, expected, "{level:?}");
        }
    }

    #[test]
    fn a_trust_tier_is_0_to_3_and_only_0_and_1_are_internal() {
        for number in 0..=3_u8 {
            let tier = TrustTier::new(number).unwrap();
            assert_eq!(tier.get(), number);
            assert_eq!(tier.is_internal(), number <= 1, "{number}");
            // The same through the serde form, which is what a Registry file uses.
            assert_eq!(
                serde_json::from_str::<TrustTier>(&number.to_string()).unwrap(),
                tier
            );
            assert_eq!(serde_json::to_string(&tier).unwrap(), number.to_string());
        }
        for number in [4_u8, 5, 127, 255] {
            assert!(TrustTier::new(number).is_err(), "{number}");
            assert!(TrustTier::try_from(number).is_err(), "{number}");
            assert!(
                serde_json::from_str::<TrustTier>(&number.to_string()).is_err(),
                "{number}"
            );
        }
        // Not a number, a negative number or a fraction is not a tier either.
        for text in ["\"3\"", "-1", "2.5", "null", "true"] {
            assert!(serde_json::from_str::<TrustTier>(text).is_err(), "{text}");
        }
        // A component with no tier recorded is untrusted, the highest number.
        assert_eq!(TrustTier::from_recorded(None), TrustTier::UNTRUSTED);
        assert_eq!(TrustTier::UNTRUSTED.get(), 3);
        assert!(!TrustTier::UNTRUSTED.is_internal());
        assert_eq!(
            TrustTier::from_recorded(Some(TrustTier::new(1).unwrap())).get(),
            1
        );
    }
}
