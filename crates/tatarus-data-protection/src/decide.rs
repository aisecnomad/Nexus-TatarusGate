//! From what was detected and where it is going to what is done about it
//! (`DAT-012`..`DAT-017`, `DAT-034`..`DAT-036`, `SUP-065`, `LIFE-062`,
//! `PRIN-111`, `PRIN-114`, `PRIN-115`, `RMP-085`).
//!
//! This is a pure function of its arguments. It reads no content and has no
//! state, so every row of the two tables in the specification can be checked
//! against it directly.
//!
//! # Personal data
//!
//! The action depends on the boundary the content is about to cross
//! ([`Boundary`]) and on the route's [`Setting`]: inside an approved
//! processing domain the [`InternalAction`](crate::setting::InternalAction) applies (by default
//! `label_and_taint`), across a boundary the [`CrossingAction`](crate::setting::CrossingAction) applies (by
//! default `redact` in Core), and the type of the second has no action that
//! lets the data through.
//!
//! # Secrets
//!
//! Secrets are handled more strictly than personal data and the route has no
//! say. A credential in a **request** blocks the call, whatever the
//! destination: `DAT-034` names an external destination, a model provider and
//! a memory store, and `PRIN-115` says that content in which a secret is
//! detected "is stopped and is not passed on". Reading the first as the whole
//! rule would let a credential through to an internal tool, which nothing in
//! the specification allows, so the destination does not matter here. Where the
//! specification says "a model provider" (`DAT-Q6` leaves its scope open)
//! every model route counts, which makes no difference once every
//! destination blocks. A credential in an **answer** (a tool result or a
//! JSON-RPC error) is cut out before the model sees it, whoever the model
//! route is.

use tatarus_core::TaintFlags;
use tatarus_inspection::DataClass;

use crate::destination::Boundary;
use crate::setting::{PersonalAction, Setting};

/// Which way the content is travelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Gate 6: a request on its way to a tool, a model or a memory store.
    Request,
    /// Gate 8: a tool result or a JSON-RPC error on its way to the model.
    Response,
}

/// What was found, as far as the decision is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Presence {
    /// Personal data was found.
    pub personal: bool,
    /// A credential was found.
    pub secret: bool,
}

/// What is done about a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SecretAction {
    /// The request is refused and nothing is sent (`DAT-034`).
    Block,
    /// The credential is cut out and the rest is delivered (`DAT-035`,
    /// `DAT-036`).
    Cut,
}

impl SecretAction {
    /// The name used in receipts and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Cut => "cut",
        }
    }
}

/// What is done with a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Decision {
    personal: Option<PersonalAction>,
    secret: Option<SecretAction>,
}

impl Decision {
    /// What is done about the personal data, when there is some.
    #[must_use]
    pub const fn personal(&self) -> Option<PersonalAction> {
        self.personal
    }

    /// What is done about the credential, when there is one.
    #[must_use]
    pub const fn secret(&self) -> Option<SecretAction> {
        self.secret
    }

    /// Whether the message is refused.
    #[must_use]
    pub fn blocks(&self) -> bool {
        self.personal == Some(PersonalAction::Block) || self.secret == Some(SecretAction::Block)
    }

    /// Whether something has to be cut out of the message before it goes on.
    #[must_use]
    pub fn cuts(&self) -> bool {
        !self.blocks()
            && (self.personal == Some(PersonalAction::Redact)
                || self.secret == Some(SecretAction::Cut))
    }

    /// What was found, as far as the taint and the label are concerned.
    const fn found(&self) -> Presence {
        Presence {
            personal: self.personal.is_some(),
            secret: self.secret.is_some(),
        }
    }

    /// The taint the message raises on its tree. Taint only rises, so a
    /// message in which something sensitive was found raises
    /// `sensitive_data` whatever was then done with it: the tree held the
    /// data when it composed or read the message (`DAT-014`).
    #[must_use]
    pub const fn taint(&self) -> TaintFlags {
        self.found().taint()
    }

    /// The data classes the message adds to its tree's label.
    #[must_use]
    pub fn data_classes(&self) -> Vec<DataClass> {
        self.found().data_classes()
    }
}

impl Presence {
    /// The taint a message raises in which this was found: `sensitive_data`
    /// for personal data or a credential, whatever is then done with it
    /// (`DAT-014`). A message refused before a decision was made raises it
    /// for what had been found by then.
    #[must_use]
    pub const fn taint(&self) -> TaintFlags {
        if self.personal || self.secret {
            TaintFlags {
                untrusted_content: false,
                sensitive_data: true,
            }
        } else {
            TaintFlags::CLEAN
        }
    }

    /// The data classes a message adds to its tree's label when this was
    /// found in it.
    #[must_use]
    pub fn data_classes(&self) -> Vec<DataClass> {
        let mut classes = Vec::new();
        if self.personal {
            classes.push(DataClass::PersonalData);
        }
        if self.secret {
            classes.push(DataClass::Secret);
        }
        classes
    }
}

/// Decides what to do with a message in which `presence` was found.
#[must_use]
pub fn decide(
    direction: Direction,
    boundary: &Boundary,
    setting: &Setting,
    presence: Presence,
) -> Decision {
    let personal = presence.personal.then(|| {
        if boundary.is_internal() {
            PersonalAction::from(setting.internal())
        } else {
            PersonalAction::from(setting.crossing())
        }
    });
    let secret = presence.secret.then_some(match direction {
        Direction::Response => SecretAction::Cut,
        Direction::Request => SecretAction::Block,
    });
    Decision { personal, secret }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destination::{Destination, Target};
    use crate::setting::{CrossingAction, Edition, InternalAction};
    use tatarus_core::TrustTier;

    fn tier(n: u8) -> Option<TrustTier> {
        Some(TrustTier::new(n).unwrap())
    }

    fn dest(target: Target, domain_approved: bool, tier: Option<TrustTier>) -> Destination {
        Destination {
            target,
            domain_approved,
            tier,
        }
    }

    fn decide_for(
        direction: Direction,
        destination: Destination,
        setting: Setting,
        presence: Presence,
    ) -> Decision {
        decide(direction, &Boundary::of(&destination), &setting, presence)
    }

    const PERSONAL: Presence = Presence {
        personal: true,
        secret: false,
    };
    const SECRET: Presence = Presence {
        personal: false,
        secret: true,
    };

    #[test]
    fn nothing_found_means_nothing_done() {
        let none = Presence {
            personal: false,
            secret: false,
        };
        let d = decide_for(
            Direction::Request,
            dest(Target::ExternalEgress, false, None),
            Setting::defaults(Edition::Core),
            none,
        );
        assert_eq!(d.personal(), None);
        assert_eq!(d.secret(), None);
        assert!(!d.blocks());
        assert!(!d.cuts());
        assert_eq!(d.taint(), TaintFlags::CLEAN);
        assert!(d.data_classes().is_empty());
    }

    #[test]
    fn personal_data_inside_an_approved_domain_is_labelled_and_tainted_by_default() {
        for target in [Target::InternalTool, Target::ModelRoute { external: false }] {
            let d = decide_for(
                Direction::Request,
                dest(target, true, tier(0)),
                Setting::defaults(Edition::Core),
                PERSONAL,
            );
            assert_eq!(
                d.personal(),
                Some(PersonalAction::LabelAndTaint),
                "{target:?}"
            );
            assert!(!d.cuts());
            assert!(!d.blocks());
            assert!(d.taint().sensitive_data);
            assert!(!d.taint().untrusted_content);
        }
    }

    #[test]
    fn personal_data_across_each_listed_boundary_is_redacted_in_core() {
        let crossings = [
            dest(Target::ExternalEgress, true, tier(0)),
            dest(Target::ModelRoute { external: true }, true, tier(0)),
            dest(Target::ModelRoute { external: false }, false, tier(0)),
            dest(Target::InternalTool, true, tier(2)),
            dest(Target::InternalTool, true, tier(3)),
            dest(Target::MemoryWrite, true, tier(0)),
        ];
        for destination in crossings {
            let d = decide_for(
                Direction::Request,
                destination,
                Setting::defaults(Edition::Core),
                PERSONAL,
            );
            assert_eq!(
                d.personal(),
                Some(PersonalAction::Redact),
                "{destination:?}"
            );
            assert!(d.cuts());
        }
    }

    #[test]
    fn personal_data_across_each_listed_boundary_is_blocked_in_enterprise() {
        for destination in [
            dest(Target::ExternalEgress, true, tier(0)),
            dest(Target::ModelRoute { external: true }, true, tier(0)),
            dest(Target::ModelRoute { external: false }, false, tier(0)),
            dest(Target::InternalTool, true, tier(3)),
            dest(Target::MemoryWrite, true, tier(0)),
        ] {
            let d = decide_for(
                Direction::Request,
                destination,
                Setting::defaults(Edition::Enterprise),
                PERSONAL,
            );
            assert_eq!(d.personal(), Some(PersonalAction::Block), "{destination:?}");
            assert!(d.blocks());
        }
    }

    #[test]
    fn no_setting_lets_personal_data_cross_a_boundary_in_clear() {
        // Every setting the types allow, against every kind of crossing.
        for internal in [
            InternalAction::LabelAndTaint,
            InternalAction::Redact,
            InternalAction::Block,
        ] {
            for crossing in [CrossingAction::Redact, CrossingAction::Block] {
                for destination in [
                    dest(Target::ExternalEgress, true, tier(0)),
                    dest(Target::ModelRoute { external: true }, true, tier(0)),
                    dest(Target::ModelRoute { external: false }, false, tier(0)),
                    dest(Target::InternalTool, false, tier(0)),
                    dest(Target::InternalTool, true, tier(2)),
                    dest(Target::InternalTool, true, None),
                    dest(Target::MemoryWrite, true, tier(0)),
                ] {
                    let d = decide_for(
                        Direction::Request,
                        destination,
                        Setting::new(internal, crossing),
                        PERSONAL,
                    );
                    assert!(
                        matches!(
                            d.personal(),
                            Some(PersonalAction::Redact | PersonalAction::Block)
                        ),
                        "{destination:?} {internal:?} {crossing:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_route_can_choose_to_redact_or_block_inside_a_domain_too() {
        let destination = dest(Target::InternalTool, true, tier(1));
        let redact = decide_for(
            Direction::Request,
            destination,
            Setting::new(InternalAction::Redact, CrossingAction::Redact),
            PERSONAL,
        );
        assert_eq!(redact.personal(), Some(PersonalAction::Redact));
        let block = decide_for(
            Direction::Request,
            destination,
            Setting::new(InternalAction::Block, CrossingAction::Redact),
            PERSONAL,
        );
        assert_eq!(block.personal(), Some(PersonalAction::Block));
    }

    #[test]
    fn a_credential_in_a_request_blocks_it_whatever_the_destination() {
        for destination in [
            dest(Target::ExternalEgress, true, tier(0)),
            dest(Target::ModelRoute { external: true }, true, tier(0)),
            // A model provider inside the deployment is still a model
            // provider (DAT-Q6).
            dest(Target::ModelRoute { external: false }, true, tier(0)),
            dest(Target::MemoryWrite, true, tier(0)),
            dest(Target::InternalTool, false, tier(0)),
            dest(Target::InternalTool, true, tier(2)),
            dest(Target::InternalTool, true, None),
            // The one row that is not listed in DAT-034: an internal tool in
            // an approved domain at an internal tier. PRIN-115 does not
            // except it either.
            dest(Target::InternalTool, true, tier(0)),
            dest(Target::InternalTool, true, tier(1)),
        ] {
            for setting in [
                Setting::defaults(Edition::Core),
                Setting::defaults(Edition::Enterprise),
                Setting::new(InternalAction::LabelAndTaint, CrossingAction::Redact),
            ] {
                let d = decide_for(Direction::Request, destination, setting, SECRET);
                assert_eq!(d.secret(), Some(SecretAction::Block), "{destination:?}");
                assert!(d.blocks());
                assert!(!d.cuts());
            }
        }
    }

    #[test]
    fn a_credential_in_an_answer_is_cut_out_whoever_the_model_route_is() {
        for destination in [
            dest(Target::ModelRoute { external: true }, false, None),
            dest(Target::ModelRoute { external: false }, true, tier(0)),
        ] {
            let d = decide_for(
                Direction::Response,
                destination,
                Setting::defaults(Edition::Core),
                SECRET,
            );
            assert_eq!(d.secret(), Some(SecretAction::Cut), "{destination:?}");
            assert!(d.cuts());
            assert!(!d.blocks());
        }
    }

    #[test]
    fn a_secret_and_personal_data_together_are_each_decided_on_their_own_row() {
        let both = Presence {
            personal: true,
            secret: true,
        };
        let d = decide_for(
            Direction::Response,
            dest(Target::ModelRoute { external: false }, true, tier(0)),
            Setting::defaults(Edition::Core),
            both,
        );
        assert_eq!(d.personal(), Some(PersonalAction::LabelAndTaint));
        assert_eq!(d.secret(), Some(SecretAction::Cut));
        assert!(d.cuts());
        assert_eq!(
            d.data_classes(),
            vec![DataClass::PersonalData, DataClass::Secret]
        );
    }

    #[test]
    fn a_block_wins_over_a_cut() {
        let both = Presence {
            personal: true,
            secret: true,
        };
        let d = decide_for(
            Direction::Request,
            dest(Target::ExternalEgress, true, tier(0)),
            Setting::defaults(Edition::Core),
            both,
        );
        assert_eq!(d.secret(), Some(SecretAction::Block));
        assert_eq!(d.personal(), Some(PersonalAction::Redact));
        assert!(d.blocks());
        assert!(!d.cuts());
    }

    #[test]
    fn the_names_of_the_actions_are_fixed() {
        assert_eq!(SecretAction::Block.as_str(), "block");
        assert_eq!(SecretAction::Cut.as_str(), "cut");
    }
}
