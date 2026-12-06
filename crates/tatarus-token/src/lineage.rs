//! What the tokens of one lineage held, one scope per audience.
//!
//! Exchange rule 9 says a child never holds more than its parent, and rule 12
//! says scope strings are compared only at one audience. Comparing a child
//! with its immediate parent alone keeps both rules for one step and loses
//! the first along a round trip: a token for the reconciler holding
//! `agent:invoke` is exchanged toward a tool, and the tool exchanges back
//! toward the reconciler asking for `agent:invoke agent:admin`. The second
//! token for the reconciler has no parent at that audience to be compared
//! with, and the tree's ceiling there allows both names.
//!
//! A [`Lineage`] closes that. It is the Token Service's record, kept in its
//! mint log under each token's `jti`, of the scope the nearest token of that
//! token's lineage held at each audience the lineage reached. A child is
//! compared with the nearest earlier token at its own audience, wherever in
//! the lineage that token is. Two children of one parent are not in each
//! other's lineage, so neither narrows the other, and no tree-wide ceiling is
//! ever lowered.

use std::collections::BTreeMap;

use tatarus_core::{Jti, ResourceUri};

use crate::{DelegationClaims, MAX_ACTOR_DEPTH, Scope};

/// The most audiences one lineage can reach: one per token, and a lineage
/// holds the root token and at most [`MAX_ACTOR_DEPTH`] exchanges after it.
pub const MAX_LINEAGE_AUDIENCES: usize = MAX_ACTOR_DEPTH + 1;

/// Why a stored lineage record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LineageError {
    /// No audience: every lineage holds at least its own token's.
    #[error("a lineage names at least one audience")]
    Empty,
    /// More audiences than one lineage can reach.
    #[error("more audiences than one lineage can reach")]
    TooMany,
    /// One audience twice: a record holds one scope for each.
    #[error("an audience is named twice")]
    DuplicateAudience,
}

/// The scope that the nearest token of a lineage held at each audience the
/// lineage reached, recorded for the token with this `jti`.
///
/// The Token Service stores a token's record under its `jti` in the same
/// transaction as the mint, and reads the parent's record back for each
/// exchange. A record it cannot read is an outage, answered with 503, and
/// never a new lineage: a record that forgot what the earlier tokens held
/// would let the widening this record exists to stop through. For that
/// reason [`Lineage::root`] makes no record for a token that carries an
/// actor chain.
///
/// The record's integrity is the mint log's. [`crate::exchange`] checks that
/// a record is kept under the parent's `jti`, names the parent's own scope at
/// its audience and is no longer than the parent's chain allows. It cannot
/// see an entry left out, since a self-exchange adds an actor and no
/// audience: an audience missing from a record is compared with the tree's
/// ceiling and the policy maximum alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lineage {
    jti: Jti,
    scopes: BTreeMap<ResourceUri, Scope>,
}

impl Lineage {
    /// The record of a token that starts a lineage: the root token of a
    /// tree, whose own audience and scope are all its lineage holds.
    ///
    /// `None` for a token that carries an actor chain. A root token has
    /// none, and every token [`crate::exchange`] mints has one, so no child
    /// can be given a new lineage in place of the record its parent's lineage
    /// built. A child's record is the one [`crate::exchange`] returns with it
    /// in [`crate::Minted`].
    #[must_use]
    pub fn root(claims: &DelegationClaims) -> Option<Self> {
        if claims.act.is_some() {
            return None;
        }
        Some(Self {
            jti: claims.jti.clone(),
            scopes: BTreeMap::from([(claims.aud.clone(), claims.scope.clone())]),
        })
    }

    /// A record read back from storage.
    ///
    /// # Errors
    /// [`LineageError`] for no audience, more than [`MAX_LINEAGE_AUDIENCES`],
    /// or one audience twice. A stored record that is refused here is not
    /// the record of any token these rules minted.
    pub fn new(
        jti: Jti,
        entries: impl IntoIterator<Item = (ResourceUri, Scope)>,
    ) -> Result<Self, LineageError> {
        let mut scopes = BTreeMap::new();
        for (audience, scope) in entries {
            if scopes.len() >= MAX_LINEAGE_AUDIENCES {
                return Err(LineageError::TooMany);
            }
            if scopes.insert(audience, scope).is_some() {
                return Err(LineageError::DuplicateAudience);
            }
        }
        if scopes.is_empty() {
            return Err(LineageError::Empty);
        }
        Ok(Self { jti, scopes })
    }

    /// The `jti` of the token this record is for.
    #[must_use]
    pub fn jti(&self) -> &Jti {
        &self.jti
    }

    /// The scope the nearest token of the lineage held at `audience`, or
    /// `None` when no token of the lineage was for that audience.
    #[must_use]
    pub fn scope_at(&self, audience: &ResourceUri) -> Option<&Scope> {
        self.scopes.get(audience)
    }

    /// The audiences the lineage reached, each with the scope its nearest
    /// token held there, in a fixed order, for storage.
    pub fn entries(&self) -> impl Iterator<Item = (&ResourceUri, &Scope)> {
        self.scopes.iter()
    }

    /// How many audiences the lineage reached.
    #[must_use]
    pub fn len(&self) -> usize {
        self.scopes.len()
    }

    /// Always `false`: a lineage holds at least its own token's audience.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }

    /// The record of a child of this record's token: the child's own scope
    /// at its audience, which replaces whatever an earlier token held there,
    /// and the rest unchanged.
    ///
    /// [`crate::exchange`] calls it only after checking that this record
    /// holds no more audiences than its token's actor chain allows and that
    /// the child's chain is within [`MAX_ACTOR_DEPTH`], so the child's record
    /// stays within [`MAX_LINEAGE_AUDIENCES`].
    pub(crate) fn child(&self, jti: Jti, audience: ResourceUri, scope: Scope) -> Self {
        let mut scopes = self.scopes.clone();
        scopes.insert(audience, scope);
        Self { jti, scopes }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jti(byte: u8) -> Jti {
        Jti::parse(&format!("{byte:02x}0c9e14-2b7f-4d63-8e1a-3f6b2c9d8e70")).unwrap()
    }

    fn audience(i: usize) -> ResourceUri {
        ResourceUri::parse(&format!("https://tool-{i}.tools.corp.example/mcp")).unwrap()
    }

    fn scope(text: &str) -> Scope {
        Scope::parse(text).unwrap()
    }

    #[test]
    fn a_stored_record_is_one_scope_for_each_audience_and_never_too_many() {
        let none: [(ResourceUri, Scope); 0] = [];
        assert_eq!(Lineage::new(jti(1), none), Err(LineageError::Empty));
        assert_eq!(
            Lineage::new(
                jti(1),
                [
                    (audience(0), scope("a:read")),
                    (audience(0), scope("a:write"))
                ]
            ),
            Err(LineageError::DuplicateAudience)
        );
        let most: Vec<_> = (0..MAX_LINEAGE_AUDIENCES)
            .map(|i| (audience(i), scope("a:read")))
            .collect();
        let lineage = Lineage::new(jti(1), most.clone()).unwrap();
        assert_eq!(lineage.len(), MAX_LINEAGE_AUDIENCES);
        assert!(!lineage.is_empty());
        let mut too_many = most;
        too_many.push((audience(MAX_LINEAGE_AUDIENCES), scope("a:read")));
        assert_eq!(Lineage::new(jti(1), too_many), Err(LineageError::TooMany));
    }

    #[test]
    fn a_child_replaces_the_scope_at_its_audience_and_keeps_the_rest() {
        let parent = Lineage::new(
            jti(1),
            [
                (audience(0), scope("a:read a:write")),
                (audience(1), scope("b:run")),
            ],
        )
        .unwrap();
        let child = parent.child(jti(2), audience(0), scope("a:read"));
        assert_eq!(child.jti(), &jti(2));
        assert_eq!(child.scope_at(&audience(0)), Some(&scope("a:read")));
        assert_eq!(child.scope_at(&audience(1)), Some(&scope("b:run")));
        assert_eq!(child.len(), 2);
        let further = child.child(jti(3), audience(2), scope("c:list"));
        assert_eq!(further.len(), 3);
        assert_eq!(further.scope_at(&audience(2)), Some(&scope("c:list")));
        // The parent's record is unchanged.
        assert_eq!(
            parent.scope_at(&audience(0)),
            Some(&scope("a:read a:write"))
        );
        assert_eq!(parent.scope_at(&audience(2)), None);
        // Stored and read back, a record is the same record.
        let stored: Vec<_> = further
            .entries()
            .map(|(aud, scope)| (aud.clone(), scope.clone()))
            .collect();
        assert_eq!(Lineage::new(jti(3), stored).unwrap(), further);
    }
}
