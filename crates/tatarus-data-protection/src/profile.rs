//! Which detection profiles run on a message (`DAT-004`, `DAT-009`,
//! `DAT-010`).
//!
//! There are two. The **pattern profile** (patterns, checksums and deny
//! lists) is cheap and finds structured identifiers: card numbers, account
//! numbers, e-mail addresses. It runs on every inspected message, whatever
//! the route, and nothing here can turn it off: [`ProfilePlan::pattern`] has
//! no setting. The **named-entity profile** finds names and addresses and is
//! slow (the specification quotes about 38 ms median and 50 ms at the 95th
//! percentile per analysis for the default engine), so it runs only where
//! policy asks for it, and by default on routes to external destinations and
//! on memory writes.
//!
//! The specification does not name the setting through which policy asks
//! (`DAT-Q5`). It is read here as one value per route,
//! [`NamedEntitySetting`], that can ask for the profile where the default
//! would not and can decline it where the default would run it.
//!
//! This crate runs no model. A deployment that has an engine supplies it
//! through [`NamedEntityProfile`]; where policy asks for the profile and no
//! engine answers, the message is refused as an outage and never passed on
//! without the profile it was configured to have.

use thiserror::Error;

use crate::destination::Boundary;

/// What a route's policy says about the named-entity profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NamedEntitySetting {
    /// No override: the profile runs on routes to external destinations and
    /// on memory writes (`DAT-010`), and on no other route.
    #[default]
    Default,
    /// Policy asks for the profile on this route.
    On,
    /// Policy does not ask for the profile on this route, even where the
    /// default would run it.
    Off,
}

/// Which profiles run on one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProfilePlan {
    named_entity: bool,
}

impl ProfilePlan {
    /// Whether the pattern profile runs. It always does (`DAT-004`).
    #[must_use]
    pub const fn pattern(&self) -> bool {
        true
    }

    /// Whether the named-entity profile runs (`DAT-009`, `DAT-010`).
    #[must_use]
    pub const fn named_entity(&self) -> bool {
        self.named_entity
    }
}

/// Reads a route's policy and its boundary into the profiles that run.
#[must_use]
pub fn plan_profiles(boundary: &Boundary, setting: NamedEntitySetting) -> ProfilePlan {
    let named_entity = match setting {
        NamedEntitySetting::On => true,
        NamedEntitySetting::Off => false,
        NamedEntitySetting::Default => boundary
            .crossings()
            .iter()
            .any(|crossing| crossing.is_external_or_memory()),
    };
    ProfilePlan { named_entity }
}

/// The location of one name or address an engine found, in bytes of the text
/// the engine was given.
///
/// The offsets are relative to *that text and no other*. The engine's own
/// finding offsets are relative to whatever frame it scanned in; a caller
/// that adapts an engine converts them first, and a span that is not on
/// character boundaries of the given text is refused, not guessed at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntitySpan {
    /// First byte of the entity.
    pub start: usize,
    /// One past the last byte of the entity.
    pub end: usize,
}

/// An engine gave no answer, or not one that can be relied on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the named-entity engine gave no answer")]
pub struct ProfileUnavailable;

/// A named-entity engine, such as Presidio with a language model.
///
/// An implementation does its work wherever the deployment put it. This
/// crate calls it with text in which no personal value has been cut yet (that
/// is what it is for), but never with a credential: a request that holds
/// one is refused before the engine is asked, and an answer is shown to it
/// with the credentials overwritten, and only when
/// [`ProfilePlan::named_entity`] is true.
pub trait NamedEntityProfile: Send + Sync {
    /// The names and addresses in `text`.
    ///
    /// # Errors
    /// [`ProfileUnavailable`] when the engine is down, late or unsure that
    /// it scanned everything. An answer that may be partial is an error:
    /// this crate treats a partial answer as a reason to refuse.
    fn find(&self, text: &str) -> Result<Vec<EntitySpan>, ProfileUnavailable>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destination::{Destination, Target};
    use tatarus_core::TrustTier;

    fn tier(n: u8) -> Option<TrustTier> {
        Some(TrustTier::new(n).unwrap())
    }

    fn boundary(target: Target, domain_approved: bool, tier: Option<TrustTier>) -> Boundary {
        Boundary::of(&Destination {
            target,
            domain_approved,
            tier,
        })
    }

    #[test]
    fn the_pattern_profile_has_no_setting_and_always_runs() {
        for setting in [
            NamedEntitySetting::Default,
            NamedEntitySetting::On,
            NamedEntitySetting::Off,
        ] {
            for b in [
                boundary(Target::InternalTool, true, tier(0)),
                boundary(Target::ExternalEgress, false, None),
                boundary(Target::MemoryWrite, true, tier(1)),
            ] {
                assert!(plan_profiles(&b, setting).pattern());
            }
        }
    }

    #[test]
    fn by_default_the_named_entity_profile_runs_toward_external_destinations_and_memory() {
        let runs = |b: &Boundary| plan_profiles(b, NamedEntitySetting::Default).named_entity();
        assert!(runs(&boundary(Target::ExternalEgress, true, tier(0))));
        assert!(runs(&boundary(
            Target::ModelRoute { external: true },
            true,
            tier(0)
        )));
        assert!(runs(&boundary(Target::MemoryWrite, true, tier(0))));
        // A partner or untrusted destination is outside the deployment in all
        // but name.
        assert!(runs(&boundary(Target::InternalTool, true, tier(2))));
        assert!(runs(&boundary(Target::InternalTool, true, tier(3))));
        assert!(runs(&boundary(Target::InternalTool, true, None)));
    }

    #[test]
    fn by_default_it_does_not_run_on_internal_routes() {
        let runs = |b: &Boundary| plan_profiles(b, NamedEntitySetting::Default).named_entity();
        assert!(!runs(&boundary(Target::InternalTool, true, tier(0))));
        assert!(!runs(&boundary(Target::InternalTool, true, tier(1))));
        assert!(!runs(&boundary(
            Target::ModelRoute { external: false },
            true,
            tier(1)
        )));
        // An internal route in a domain that is not approved is a crossing
        // for the action but not an external destination: the specification's
        // default scope names external destinations and memory writes only.
        assert!(!runs(&boundary(Target::InternalTool, false, tier(0))));
        assert!(!runs(&boundary(
            Target::ModelRoute { external: false },
            false,
            tier(0)
        )));
    }

    #[test]
    fn policy_can_ask_for_the_profile_on_any_route() {
        for b in [
            boundary(Target::InternalTool, true, tier(0)),
            boundary(Target::ModelRoute { external: false }, true, tier(1)),
            boundary(Target::ExternalEgress, false, None),
        ] {
            assert!(plan_profiles(&b, NamedEntitySetting::On).named_entity());
        }
    }

    #[test]
    fn policy_can_decline_the_profile_where_the_default_would_run_it() {
        for b in [
            boundary(Target::ExternalEgress, false, None),
            boundary(Target::MemoryWrite, true, tier(0)),
        ] {
            assert!(!plan_profiles(&b, NamedEntitySetting::Off).named_entity());
        }
    }

    #[test]
    fn no_setting_means_no_override() {
        assert_eq!(NamedEntitySetting::default(), NamedEntitySetting::Default);
    }
}
