//! Scope at one audience.

use std::collections::BTreeSet;
use std::fmt;

use tatarus_core::ScopeName;

/// The most scope names one token may carry. A longer list is refused, not
/// cut, so a scope never means less than its text says.
pub const MAX_SCOPE_NAMES: usize = 64;

/// Why a scope was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    /// Empty, a name that is not a valid scope name, or irregular spacing.
    #[error("malformed scope")]
    Malformed,
    /// The same name twice.
    #[error("duplicate scope name")]
    Duplicate,
    /// More than [`MAX_SCOPE_NAMES`] names.
    #[error("too many scope names")]
    TooMany,
}

/// A non-empty set of scope names, meaningful only at one audience.
///
/// A scope does not record its audience; whoever holds it does: a token's
/// `aud`, or the target a tree's ceiling is kept for. Exchange rule 12 forbids
/// comparing scope strings across audiences, so [`Scope::is_within`] is only
/// ever called on two scopes for the same audience. [`crate::exchange`] checks
/// that before it calls it.
///
/// The claim has one spelling: the names in order, one space apart. Order on
/// input does not matter (RFC 6749, section 3.3), but empty names, doubled
/// spaces and duplicates are refused rather than repaired.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Scope(BTreeSet<ScopeName>);

impl Scope {
    /// Parses a `scope` claim or request parameter.
    ///
    /// # Errors
    /// [`ScopeError`] for an empty string, an invalid name, a leading,
    /// trailing or doubled space, a duplicate or too many names.
    pub fn parse(text: &str) -> Result<Self, ScopeError> {
        if text.is_empty() {
            return Err(ScopeError::Malformed);
        }
        Self::collect(
            text.split(' ')
                .map(|part| ScopeName::parse(part).map_err(|_| ScopeError::Malformed)),
        )
    }

    /// Builds a scope from names.
    ///
    /// # Errors
    /// [`ScopeError`] for no names, a duplicate or too many names.
    pub fn from_names<I>(names: I) -> Result<Self, ScopeError>
    where
        I: IntoIterator<Item = ScopeName>,
    {
        Self::collect(names.into_iter().map(Ok))
    }

    fn collect<I>(names: I) -> Result<Self, ScopeError>
    where
        I: Iterator<Item = Result<ScopeName, ScopeError>>,
    {
        let mut set = BTreeSet::new();
        for name in names {
            if !set.insert(name?) {
                return Err(ScopeError::Duplicate);
            }
            if set.len() > MAX_SCOPE_NAMES {
                return Err(ScopeError::TooMany);
            }
        }
        if set.is_empty() {
            return Err(ScopeError::Malformed);
        }
        Ok(Self(set))
    }

    /// Whether every name here is also in `other`. Both scopes must be for the
    /// same audience; across audiences the answer means nothing.
    #[must_use]
    pub fn is_within(&self, other: &Self) -> bool {
        self.0.is_subset(&other.0)
    }

    /// Whether any name here is in `names`.
    #[must_use]
    pub fn contains_any(&self, names: &BTreeSet<ScopeName>) -> bool {
        !self.0.is_disjoint(names)
    }

    /// Whether `name` is granted.
    #[must_use]
    pub fn contains(&self, name: &ScopeName) -> bool {
        self.0.contains(name)
    }

    /// The names, in order.
    pub fn names(&self) -> impl Iterator<Item = &ScopeName> {
        self.0.iter()
    }

    /// The claim: the names in order, one space apart.
    #[must_use]
    pub fn to_claim(&self) -> String {
        let mut claim = String::new();
        for name in &self.0 {
            if !claim.is_empty() {
                claim.push(' ');
            }
            claim.push_str(name.as_str());
        }
        claim
    }
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Scope({})", self.to_claim())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_spelling_for_each_scope() {
        let scope = Scope::parse("ledger:write ledger:read").unwrap();
        assert_eq!(scope.to_claim(), "ledger:read ledger:write");
        assert_eq!(Scope::parse(&scope.to_claim()).unwrap(), scope);
    }

    #[test]
    fn irregular_spellings_are_refused_not_repaired() {
        for bad in ["", " a", "a ", "a  b", "A", "a\tb", "a,b", "\u{a0}a"] {
            assert_eq!(Scope::parse(bad), Err(ScopeError::Malformed), "{bad:?}");
        }
        assert_eq!(Scope::parse("a b a"), Err(ScopeError::Duplicate));
    }

    #[test]
    fn a_scope_has_at_most_the_maximum_number_of_names() {
        let names: Vec<String> = (0..=MAX_SCOPE_NAMES).map(|i| format!("s{i}")).collect();
        assert_eq!(Scope::parse(&names.join(" ")), Err(ScopeError::TooMany));
        let fits = names.get(..MAX_SCOPE_NAMES).unwrap().join(" ");
        assert_eq!(
            Scope::parse(&fits).unwrap().names().count(),
            MAX_SCOPE_NAMES
        );
    }

    #[test]
    fn an_empty_set_of_names_is_not_a_scope() {
        assert_eq!(Scope::from_names([]), Err(ScopeError::Malformed));
    }

    #[test]
    fn within_is_the_subset_relation() {
        let read = Scope::parse("ledger:read").unwrap();
        let both = Scope::parse("ledger:read ledger:write").unwrap();
        assert!(read.is_within(&both));
        assert!(read.is_within(&read));
        assert!(!both.is_within(&read));
    }
}
