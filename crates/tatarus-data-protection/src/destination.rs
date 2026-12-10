//! Where content is going, and which side of a boundary that puts it on
//! (`DAT-012`, `DAT-013`, `DAT-015`, `SUP-065`).
//!
//! The default action on personal data depends on the boundary the content is
//! about to cross, not on what it looks like. The specification has two rows:
//!
//! | Where the content is going | Default |
//! |---|---|
//! | An internal tool or model route inside an approved processing domain | `label_and_taint` |
//! | External egress, an external or unapproved model route, trust tier 2 or 3, or a memory write | `redact` in Core |
//!
//! A [`Destination`] holds the facts, and [`Boundary::of`] reads them into
//! one row. The facts come from signed configuration (the Registry and the
//! route). They never come from the call, from the content or from the model.
//!
//! # Reading the facts strictly
//!
//! Content is *internal* only when every fact says so. A fact the Registry
//! does not record is read against the content: a destination with no
//! recorded trust tier is untrusted, and a domain that is not recorded as
//! approved is not approved (`DAT-Q4`: how a domain counts as approved before
//! the processing-domain matrix ships is open, so this crate asks for a
//! plain yes). The two rows do not say what an internal tool outside an
//! approved domain is; it is read as the second row.

use std::collections::BTreeSet;
use std::fmt;

use tatarus_core::TrustTier;

/// What the content is bound for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Target {
    /// A tool or an agent inside the deployment.
    InternalTool,
    /// A model route.
    ModelRoute {
        /// Whether the provider is outside the deployment.
        external: bool,
    },
    /// A write to the memory store.
    MemoryWrite,
    /// A destination outside the deployment, reached through the egress
    /// enforcement point.
    ExternalEgress,
}

/// The facts about where content is going.
///
/// There is no `Default`, and the struct is filled in field by field, so a
/// fact added later is a compile error at every place that builds one and
/// never a silent `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Destination {
    /// What the content is bound for.
    pub target: Target,
    /// Whether the Registry records the destination's processing domain as
    /// approved for this data. Pass `false` for a domain that is not
    /// recorded, not yet approved, or about which nothing is known.
    pub domain_approved: bool,
    /// The trust tier of the destination. `None` means the Registry records
    /// none, which is read as untrusted.
    pub tier: Option<TrustTier>,
}

/// One reason content crosses a boundary where personal data must not leave
/// in clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Crossing {
    /// External egress.
    ExternalEgress,
    /// A model route outside the deployment.
    ExternalModelRoute,
    /// A model route inside the deployment whose domain is not approved.
    UnapprovedModelRoute,
    /// An internal tool whose domain is not approved. The specification does
    /// not name this case; it is read as a crossing.
    UnapprovedTool,
    /// A destination of trust tier 2 (partner) or 3 (untrusted), or one with
    /// no recorded tier.
    PartnerOrUntrustedTier,
    /// A write to the memory store.
    MemoryWrite,
}

impl Crossing {
    /// The name used in receipts and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExternalEgress => "external_egress",
            Self::ExternalModelRoute => "external_model_route",
            Self::UnapprovedModelRoute => "unapproved_model_route",
            Self::UnapprovedTool => "unapproved_tool",
            Self::PartnerOrUntrustedTier => "partner_or_untrusted_tier",
            Self::MemoryWrite => "memory_write",
        }
    }

    /// Whether the destination is outside the deployment or holds content
    /// for good, which is where the named-entity profile runs by default
    /// (`DAT-010`).
    #[must_use]
    pub const fn is_external_or_memory(self) -> bool {
        match self {
            Self::ExternalEgress
            | Self::ExternalModelRoute
            | Self::PartnerOrUntrustedTier
            | Self::MemoryWrite => true,
            Self::UnapprovedModelRoute | Self::UnapprovedTool => false,
        }
    }
}

impl fmt::Display for Crossing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which row of the specification's table a destination is in.
///
/// A destination can cross for several reasons at once (a tier 3 external
/// destination, say); every one is kept, so a receipt can name them all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Boundary {
    crossings: BTreeSet<Crossing>,
}

impl Boundary {
    /// Reads the facts into a boundary.
    #[must_use]
    pub fn of(destination: &Destination) -> Self {
        let mut crossings = BTreeSet::new();
        match destination.target {
            Target::ExternalEgress => {
                crossings.insert(Crossing::ExternalEgress);
            }
            Target::MemoryWrite => {
                crossings.insert(Crossing::MemoryWrite);
            }
            Target::ModelRoute { external: true } => {
                crossings.insert(Crossing::ExternalModelRoute);
            }
            Target::ModelRoute { external: false } => {
                if !destination.domain_approved {
                    crossings.insert(Crossing::UnapprovedModelRoute);
                }
            }
            Target::InternalTool => {
                if !destination.domain_approved {
                    crossings.insert(Crossing::UnapprovedTool);
                }
            }
        }
        if !TrustTier::from_recorded(destination.tier).is_internal() {
            crossings.insert(Crossing::PartnerOrUntrustedTier);
        }
        Self { crossings }
    }

    /// Whether the content stays inside an approved processing domain, so
    /// that the default is `label_and_taint`.
    #[must_use]
    pub fn is_internal(&self) -> bool {
        self.crossings.is_empty()
    }

    /// The reasons the content crosses a boundary. Empty for an internal
    /// destination.
    #[must_use]
    pub fn crossings(&self) -> &BTreeSet<Crossing> {
        &self.crossings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn an_internal_tool_in_an_approved_domain_at_an_internal_tier_is_inside() {
        for n in [0, 1] {
            let b = boundary(Target::InternalTool, true, tier(n));
            assert!(b.is_internal(), "tier {n}");
            assert!(b.crossings().is_empty());
        }
    }

    #[test]
    fn an_internal_model_route_in_an_approved_domain_is_inside() {
        assert!(boundary(Target::ModelRoute { external: false }, true, tier(0)).is_internal());
    }

    #[test]
    fn each_kind_of_destination_in_the_specifications_second_row_is_a_crossing() {
        // The five kinds of destination named by DAT-015, plus the tier 3
        // case it lists with them.
        let cases = [
            (
                boundary(Target::ExternalEgress, true, tier(0)),
                Crossing::ExternalEgress,
            ),
            (
                boundary(Target::ModelRoute { external: true }, true, tier(0)),
                Crossing::ExternalModelRoute,
            ),
            (
                boundary(Target::ModelRoute { external: false }, false, tier(0)),
                Crossing::UnapprovedModelRoute,
            ),
            (
                boundary(Target::InternalTool, true, tier(2)),
                Crossing::PartnerOrUntrustedTier,
            ),
            (
                boundary(Target::InternalTool, true, tier(3)),
                Crossing::PartnerOrUntrustedTier,
            ),
            (
                boundary(Target::MemoryWrite, true, tier(0)),
                Crossing::MemoryWrite,
            ),
        ];
        for (b, crossing) in cases {
            assert!(!b.is_internal(), "{crossing}");
            assert_eq!(
                b.crossings().iter().copied().collect::<Vec<_>>(),
                [crossing]
            );
        }
    }

    #[test]
    fn a_domain_that_is_not_recorded_as_approved_is_a_boundary() {
        let b = boundary(Target::InternalTool, false, tier(0));
        assert_eq!(
            b.crossings().iter().copied().collect::<Vec<_>>(),
            [Crossing::UnapprovedTool]
        );
    }

    #[test]
    fn a_tier_the_registry_does_not_record_is_untrusted() {
        let b = boundary(Target::InternalTool, true, None);
        assert!(!b.is_internal());
        assert!(b.crossings().contains(&Crossing::PartnerOrUntrustedTier));
    }

    #[test]
    fn every_reason_to_cross_is_kept() {
        let b = boundary(Target::ExternalEgress, false, tier(3));
        assert_eq!(
            b.crossings().iter().copied().collect::<Vec<_>>(),
            [Crossing::ExternalEgress, Crossing::PartnerOrUntrustedTier]
        );
        let b = boundary(Target::ModelRoute { external: true }, false, None);
        assert_eq!(
            b.crossings().iter().copied().collect::<Vec<_>>(),
            [
                Crossing::ExternalModelRoute,
                Crossing::PartnerOrUntrustedTier
            ]
        );
    }

    #[test]
    fn memory_and_external_destinations_are_where_the_named_entity_profile_runs() {
        for crossing in [
            Crossing::ExternalEgress,
            Crossing::ExternalModelRoute,
            Crossing::PartnerOrUntrustedTier,
            Crossing::MemoryWrite,
        ] {
            assert!(crossing.is_external_or_memory(), "{crossing}");
        }
        for crossing in [Crossing::UnapprovedModelRoute, Crossing::UnapprovedTool] {
            assert!(!crossing.is_external_or_memory(), "{crossing}");
        }
    }

    #[test]
    fn the_names_of_the_crossings_are_fixed_and_distinct() {
        let all = [
            Crossing::ExternalEgress,
            Crossing::ExternalModelRoute,
            Crossing::UnapprovedModelRoute,
            Crossing::UnapprovedTool,
            Crossing::PartnerOrUntrustedTier,
            Crossing::MemoryWrite,
        ];
        let names: BTreeSet<&str> = all.iter().map(|c| c.as_str()).collect();
        assert_eq!(names.len(), all.len());
        assert_eq!(Crossing::ExternalEgress.to_string(), "external_egress");
        assert_eq!(Crossing::MemoryWrite.to_string(), "memory_write");
    }
}
