//! What a route is configured to do with detected personal data
//! (`DAT-012`, `DAT-013`, `DAT-015`, `DAT-016`, `DAT-017`, `PRIN-111`,
//! `PRIN-114`).
//!
//! A setting has one action for each row of the specification's table. The
//! type of each action lists only the actions that are allowed on that row,
//! so a setting that lets personal data cross a boundary in clear is not a
//! value the language can express (`DAT-017`): the crossing row has no
//! `label_and_taint`.
//!
//! # Tokenisation
//!
//! The specification's Enterprise default is "tokenise or block", and
//! `DAT-Q2` leaves what chooses between them open. Nothing here tokenises:
//! the Roadmap names no phase for it and a token needs a store, a tenant and
//! a session this crate does not have. The Enterprise default is therefore
//! the other option, [`CrossingAction::Block`], which satisfies `DAT-016` and
//! `DAT-017` (a destination receives a request with tokens or nothing).
//! A tokeniser would add a third variant to [`CrossingAction`], and the
//! compiler would then show every `match` that has to handle it.

use std::fmt;

/// Which edition's defaults apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Edition {
    /// The MIT-licensed edition: redaction and label-and-taint.
    Core,
    /// The Enterprise edition: tokenise or block where Core redacts.
    Enterprise,
}

/// What happens to personal data bound for a destination inside an approved
/// processing domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InternalAction {
    /// The data passes intact to a backend cleared for it, and the tree's
    /// `sensitive_data` flag is raised (`DAT-013`, `DAT-014`). The default.
    LabelAndTaint,
    /// The data is replaced, as it would be at a boundary. A route that
    /// would rather break an internal tool than let it see the data.
    Redact,
    /// The request is refused.
    Block,
}

/// What happens to personal data bound across a boundary: external egress,
/// an external or unapproved model route, a destination of trust tier 2 or 3,
/// or a memory write (`DAT-015`, `DAT-016`).
///
/// There is no variant that lets the data through (`DAT-017`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CrossingAction {
    /// Each detected value is replaced by a fixed placeholder. The Core
    /// default.
    Redact,
    /// The request is refused. The Enterprise default here, because no
    /// tokeniser exists (see the module documentation).
    Block,
}

/// The two actions of a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Setting {
    internal: InternalAction,
    crossing: CrossingAction,
}

impl Setting {
    /// A setting with the given actions.
    #[must_use]
    pub const fn new(internal: InternalAction, crossing: CrossingAction) -> Self {
        Self { internal, crossing }
    }

    /// The defaults of an edition, which a route with no setting of its own
    /// gets (`RMP-085`).
    #[must_use]
    pub const fn defaults(edition: Edition) -> Self {
        match edition {
            Edition::Core => Self::new(InternalAction::LabelAndTaint, CrossingAction::Redact),
            Edition::Enterprise => Self::new(InternalAction::LabelAndTaint, CrossingAction::Block),
        }
    }

    /// The action inside an approved processing domain.
    #[must_use]
    pub const fn internal(&self) -> InternalAction {
        self.internal
    }

    /// The action across a boundary.
    #[must_use]
    pub const fn crossing(&self) -> CrossingAction {
        self.crossing
    }
}

/// The treatment a decision settled on for personal data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PersonalAction {
    /// The data passes intact; the tree is labelled and tainted.
    LabelAndTaint,
    /// Each detected value is replaced.
    Redact,
    /// The request is refused.
    Block,
}

impl PersonalAction {
    /// The name used in receipts and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LabelAndTaint => "label_and_taint",
            Self::Redact => "redact",
            Self::Block => "block",
        }
    }
}

impl fmt::Display for PersonalAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<InternalAction> for PersonalAction {
    fn from(action: InternalAction) -> Self {
        match action {
            InternalAction::LabelAndTaint => Self::LabelAndTaint,
            InternalAction::Redact => Self::Redact,
            InternalAction::Block => Self::Block,
        }
    }
}

impl From<CrossingAction> for PersonalAction {
    fn from(action: CrossingAction) -> Self {
        match action {
            CrossingAction::Redact => Self::Redact,
            CrossingAction::Block => Self::Block,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_redacts_across_a_boundary_and_labels_inside_one() {
        let setting = Setting::defaults(Edition::Core);
        assert_eq!(setting.internal(), InternalAction::LabelAndTaint);
        assert_eq!(setting.crossing(), CrossingAction::Redact);
    }

    #[test]
    fn enterprise_has_no_tokeniser_so_it_blocks_across_a_boundary() {
        let setting = Setting::defaults(Edition::Enterprise);
        assert_eq!(setting.internal(), InternalAction::LabelAndTaint);
        assert_eq!(setting.crossing(), CrossingAction::Block);
    }

    #[test]
    fn no_action_of_the_crossing_row_is_the_one_that_lets_data_through() {
        for crossing in [CrossingAction::Redact, CrossingAction::Block] {
            assert_ne!(
                PersonalAction::from(crossing),
                PersonalAction::LabelAndTaint
            );
        }
    }

    #[test]
    fn every_action_has_its_own_name() {
        let names = [
            PersonalAction::LabelAndTaint.as_str(),
            PersonalAction::Redact.as_str(),
            PersonalAction::Block.as_str(),
        ];
        assert_eq!(names, ["label_and_taint", "redact", "block"]);
        assert_eq!(PersonalAction::Redact.to_string(), "redact");
    }
}
