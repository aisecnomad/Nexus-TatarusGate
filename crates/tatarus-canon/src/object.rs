//! JSON objects.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::collections::btree_map;
use std::fmt;

use crate::order::cmp_utf16;
use crate::value::Value;

/// A member name was already present in the object.
///
/// Two members with one name are how two parsers come to read one document
/// differently: one keeps the first, another the last. An [`Object`] never
/// holds both, and never picks one of them silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the object already has a member with that name")]
pub struct DuplicateKey;

/// A JSON object: member names, each with one value.
///
/// Names are unique, and they are compared after unescaping, so the object
/// has no notion of two spellings of one name. Iteration is in the order
/// canonical JSON writes members (RFC 8785 section 3.2.3: by UTF-16 code
/// unit), which makes every traversal deterministic and independent of the
/// order the members arrived in.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Object {
    members: BTreeMap<Name, Value>,
}

impl Object {
    /// An empty object.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            members: BTreeMap::new(),
        }
    }

    /// The number of members.
    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether the object has no members.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// The value of the member called `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.members.get(&name as &dyn AsName)
    }

    /// The value of the member called `name`, for changing it in place.
    #[must_use]
    pub fn get_mut(&mut self, name: &str) -> Option<&mut Value> {
        self.members.get_mut(&name as &dyn AsName)
    }

    /// Whether the object has a member called `name`.
    #[must_use]
    pub fn contains_key(&self, name: &str) -> bool {
        self.members.contains_key(&name as &dyn AsName)
    }

    /// Adds a member.
    ///
    /// # Errors
    /// Returns [`DuplicateKey`] when the object already has a member with
    /// that name. The object is left as it was: the existing value is not
    /// replaced. To replace a value on purpose, use [`Object::get_mut`] or
    /// [`Object::remove`] first.
    pub fn insert(&mut self, name: impl Into<String>, value: Value) -> Result<(), DuplicateKey> {
        self.slot(name.into())?.fill(value);
        Ok(())
    }

    /// Removes the member called `name` and returns its value.
    pub fn remove(&mut self, name: &str) -> Option<Value> {
        self.members.remove(&name as &dyn AsName)
    }

    /// The members in canonical order.
    #[must_use]
    pub fn iter(&self) -> Iter<'_> {
        Iter {
            inner: self.members.iter(),
        }
    }

    /// Reserves the place of a member before its value exists.
    ///
    /// The parser calls this as soon as it has read a name, so a duplicate is
    /// refused before any work is spent on its value.
    pub(crate) fn slot(&mut self, name: String) -> Result<Slot<'_>, DuplicateKey> {
        match self.members.entry(Name(name)) {
            btree_map::Entry::Vacant(entry) => Ok(Slot { entry }),
            btree_map::Entry::Occupied(_) => Err(DuplicateKey),
        }
    }

    /// An object with one member.
    pub(crate) fn single(name: impl Into<String>, value: Value) -> Self {
        let mut members = BTreeMap::new();
        members.insert(Name(name.into()), value);
        Self { members }
    }
}

/// The place of a member whose name is known to be new.
pub(crate) struct Slot<'a> {
    entry: btree_map::VacantEntry<'a, Name, Value>,
}

impl Slot<'_> {
    /// Gives the member its value.
    pub(crate) fn fill(self, value: Value) {
        self.entry.insert(value);
    }
}

impl fmt::Debug for Object {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

/// The members of an [`Object`] in canonical order. See [`Object::iter`].
#[derive(Debug, Clone)]
pub struct Iter<'a> {
    inner: btree_map::Iter<'a, Name, Value>,
}

impl<'a> Iterator for Iter<'a> {
    type Item = (&'a str, &'a Value);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner
            .next()
            .map(|(name, value)| (name.0.as_str(), value))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl ExactSizeIterator for Iter<'_> {}

impl<'a> IntoIterator for &'a Object {
    type Item = (&'a str, &'a Value);
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// The members of an [`Object`], by value, in canonical order.
#[derive(Debug)]
pub struct IntoIter {
    inner: btree_map::IntoIter<Name, Value>,
}

impl Iterator for IntoIter {
    type Item = (String, Value);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(name, value)| (name.0, value))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl ExactSizeIterator for IntoIter {}

impl IntoIterator for Object {
    type Item = (String, Value);
    type IntoIter = IntoIter;

    fn into_iter(self) -> Self::IntoIter {
        IntoIter {
            inner: self.members.into_iter(),
        }
    }
}

/// A member name, ordered as canonical JSON orders names.
///
/// Keeping the map in this order means the canonical writer walks it as it
/// is. An order imposed at write time instead would be a second place where
/// the order could be got wrong.
#[derive(Clone, PartialEq, Eq)]
struct Name(String);

impl Ord for Name {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_utf16(&self.0, &other.0)
    }
}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

/// Anything that can stand for a member name in a lookup.
///
/// The map is ordered by [`Name`], not by `str`, so `Name` cannot offer
/// `Borrow<str>`: that would promise the two orders agree, and they do not.
/// Looking a name up through this trait compares in the map's own order and
/// needs no allocation.
trait AsName {
    fn text(&self) -> &str;
}

impl AsName for Name {
    fn text(&self) -> &str {
        &self.0
    }
}

impl AsName for &str {
    fn text(&self) -> &str {
        self
    }
}

impl<'a> Borrow<dyn AsName + 'a> for Name {
    fn borrow(&self) -> &(dyn AsName + 'a) {
        self
    }
}

impl PartialEq for dyn AsName + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.text() == other.text()
    }
}

impl Eq for dyn AsName + '_ {}

impl Ord for dyn AsName + '_ {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_utf16(self.text(), other.text())
    }
}

impl PartialOrd for dyn AsName + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number(n: u8) -> Value {
        Value::from(n)
    }

    #[test]
    fn a_new_object_is_empty() {
        let object = Object::new();
        assert!(object.is_empty());
        assert_eq!(object.len(), 0);
        assert_eq!(object.get("a"), None);
        assert_eq!(object, Object::default());
    }

    #[test]
    fn insert_refuses_a_second_member_with_the_same_name() {
        let mut object = Object::new();
        assert_eq!(object.insert("a", number(1)), Ok(()));
        assert_eq!(object.insert("a", number(2)), Err(DuplicateKey));
        // The first value stays. Neither "first wins" nor "last wins" is
        // applied: the caller has to decide.
        assert_eq!(object.get("a"), Some(&number(1)));
        assert_eq!(object.len(), 1);
    }

    #[test]
    fn lookup_finds_names_on_both_sides_of_the_surrogate_range() {
        // The map is ordered by UTF-16 code unit. A lookup that compared by
        // bytes would walk the tree the wrong way for these names.
        let names = [
            "\u{1f600}",
            "\u{fb33}",
            "\u{e000}",
            "\u{d7ff}",
            "a",
            "",
            "\u{10ffff}",
        ];
        let mut object = Object::new();
        for (index, name) in names.iter().enumerate() {
            object
                .insert(*name, number(u8::try_from(index).unwrap()))
                .unwrap();
        }
        for (index, name) in names.iter().enumerate() {
            assert_eq!(
                object.get(name),
                Some(&number(u8::try_from(index).unwrap())),
                "{name:?}"
            );
            assert!(object.contains_key(name));
        }
        assert_eq!(object.get("b"), None);
        assert!(!object.contains_key("\u{1f601}"));
    }

    #[test]
    fn iteration_is_in_canonical_order_whatever_the_insertion_order() {
        let mut forward = Object::new();
        let mut backward = Object::new();
        let names = ["\u{fb33}", "\u{1f600}", "b", "a", ""];
        for name in names {
            forward.insert(name, Value::Null).unwrap();
        }
        for name in names.iter().rev() {
            backward.insert(*name, Value::Null).unwrap();
        }
        let expected = vec!["", "a", "b", "\u{1f600}", "\u{fb33}"];
        assert_eq!(
            forward.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            backward.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(forward, backward);
        assert_eq!(forward.iter().len(), 5);
        let owned: Vec<String> = forward.into_iter().map(|(name, _)| name).collect();
        assert_eq!(owned, expected);
    }

    #[test]
    fn get_mut_and_remove_change_the_object() {
        let mut object = Object::single("a", number(1));
        if let Some(value) = object.get_mut("a") {
            *value = number(2);
        }
        assert_eq!(object.get("a"), Some(&number(2)));
        assert_eq!(object.remove("a"), Some(number(2)));
        assert_eq!(object.remove("a"), None);
        assert!(object.is_empty());
        // After removal the name is free again.
        assert_eq!(object.insert("a", number(3)), Ok(()));
    }

    #[test]
    fn a_reserved_slot_that_is_dropped_leaves_no_member() {
        let mut object = Object::new();
        drop(object.slot("a".to_owned()).unwrap());
        assert!(object.is_empty());
        object.slot("a".to_owned()).unwrap().fill(Value::Null);
        assert!(object.slot("a".to_owned()).is_err());
    }

    #[test]
    fn debug_shows_members_as_a_map() {
        let object = Object::single("a", Value::Bool(true));
        assert_eq!(format!("{object:?}"), "{\"a\": Bool(true)}");
    }
}
