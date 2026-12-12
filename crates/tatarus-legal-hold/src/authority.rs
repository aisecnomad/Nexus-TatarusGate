//! The authorisation port.
//!
//! The specification does not say which role may place or lift a legal hold
//! (open question OBS-Q16), so this crate does not decide. The embedding
//! service implements [`HoldAuthority`] against its own role model and the
//! register consults it before every placement and lifting. The actor is
//! recorded in the receipt either way, so whoever is later given the role,
//! the ledger shows who acted.

use std::collections::BTreeSet;
use std::fmt;

use crate::hold::{Actor, Hold, HoldSpec};

/// Decides whether an actor may place or lift a hold.
///
/// Both methods are pure: they are given everything they need and are not
/// expected to read a clock or a store. A port that cannot decide returns
/// `false`, which the register turns into
/// [`LegalHoldError::NotAuthorised`](crate::LegalHoldError::NotAuthorised).
pub trait HoldAuthority: Send + Sync + fmt::Debug {
    /// Whether `actor` may place a hold with this specification.
    fn may_place(&self, actor: &Actor, spec: &HoldSpec) -> bool;

    /// Whether `actor` may lift this hold. The hold is passed whole so a port
    /// can, for example, let only the placer or a second person lift it.
    fn may_lift(&self, actor: &Actor, hold: &Hold) -> bool;
}

/// Refuses every actor. The safe default until a deployment has answered
/// OBS-Q16 and wired a real port.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DenyAll;

impl HoldAuthority for DenyAll {
    fn may_place(&self, _actor: &Actor, _spec: &HoldSpec) -> bool {
        false
    }

    fn may_lift(&self, _actor: &Actor, _hold: &Hold) -> bool {
        false
    }
}

/// Allows a fixed set of actors to both place and lift holds.
///
/// Enough for a deployment that names its legal-hold officers in
/// configuration, and for tests. A port that distinguishes placing from
/// lifting, or that applies a two-person rule, implements
/// [`HoldAuthority`] itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActorAllowList {
    actors: BTreeSet<Actor>,
}

impl ActorAllowList {
    /// Builds the list from the actors allowed.
    #[must_use]
    pub fn new(actors: impl IntoIterator<Item = Actor>) -> Self {
        Self {
            actors: actors.into_iter().collect(),
        }
    }

    /// Whether `actor` is on the list.
    #[must_use]
    pub fn contains(&self, actor: &Actor) -> bool {
        self.actors.contains(actor)
    }
}

impl HoldAuthority for ActorAllowList {
    fn may_place(&self, actor: &Actor, _spec: &HoldSpec) -> bool {
        self.contains(actor)
    }

    fn may_lift(&self, actor: &Actor, _hold: &Hold) -> bool {
        self.contains(actor)
    }
}
