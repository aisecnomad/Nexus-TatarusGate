//! Why a hold could not be placed or lifted.

use std::fmt;

use crate::hold::HoldId;

/// The operation an actor asked for, named in a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HoldAction {
    /// Placing a new hold.
    Place,
    /// Lifting an existing hold.
    Lift,
}

impl fmt::Display for HoldAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Place => "place",
            Self::Lift => "lift",
        })
    }
}

/// Why the register refused an operation. Nothing in the register changes
/// when one of these is returned.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LegalHoldError {
    /// The action predates placement or its exact time cannot be receipted.
    #[error("invalid legal-hold action time")]
    InvalidTime,
    /// No hold with this identifier exists in the register.
    #[error("no legal hold {0} exists")]
    Unknown(HoldId),
    /// The hold was lifted earlier and cannot be lifted twice. A lifted hold
    /// stays in the register as a record; a new hold is placed afresh.
    #[error("legal hold {0} was already lifted")]
    AlreadyLifted(HoldId),
    /// The register holds as many holds as it was built for. Lifted holds
    /// count until [`LegalHoldRegister::prune_lifted`](crate::LegalHoldRegister::prune_lifted)
    /// removes them.
    #[error("the legal-hold register is full: it holds {capacity} holds")]
    Full {
        /// The register's capacity.
        capacity: usize,
    },
    /// A hold names more subjects and trees than the bound allows.
    #[error("a legal hold names at most {max} targets, received at least {given}")]
    TooManyTargets {
        /// The most targets a hold may name.
        max: usize,
        /// Distinct targets seen before stopping at the first excess target.
        given: usize,
    },
    /// A hold names nothing. A hold with no target would suspend nothing and
    /// could only mislead a reader of the receipt.
    #[error("a legal hold must name at least one subject or delegation tree")]
    Empty,
    /// The reason text is longer than the bound.
    #[error("the reason is {given} bytes long; at most {max} are allowed")]
    ReasonTooLong {
        /// The longest reason allowed, in bytes.
        max: usize,
        /// The length given, in bytes.
        given: usize,
    },
    /// The authorisation port refused the actor. See the crate documentation
    /// on open question OBS-Q16 for why the role is not fixed here.
    #[error("the actor is not authorised to {action} a legal hold")]
    NotAuthorised {
        /// What the actor asked to do.
        action: HoldAction,
    },
    /// The receipt could not be encoded canonically. The receipt carries only
    /// strings and small integers, so this is not expected in practice; it is
    /// surfaced rather than swallowed because a hold without a receipt would
    /// break OBS-111.
    #[error("the hold receipt could not be encoded canonically: {0}")]
    Encoding(String),
}
