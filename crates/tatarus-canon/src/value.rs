//! JSON values.

use std::borrow::Cow;
use std::fmt;

use crate::number::Number;
use crate::object::Object;

/// A JSON value.
///
/// A `Value` is what a JSON text means once every question about its
/// spelling has been answered: numbers are doubles, member names are unique,
/// strings are Unicode. Two values are equal exactly when they have the same
/// canonical form ([`to_canonical_bytes`](crate::to_canonical_bytes)).
#[derive(Clone, PartialEq, Eq, Default)]
pub enum Value {
    /// `null`.
    #[default]
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number.
    Number(Number),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Value>),
    /// An object.
    Object(Object),
}

impl Value {
    /// Whether the value is `null`.
    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// The boolean, when the value is one.
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        if let Self::Bool(b) = self {
            Some(*b)
        } else {
            None
        }
    }

    /// The number, when the value is one.
    #[must_use]
    pub const fn as_number(&self) -> Option<Number> {
        if let Self::Number(n) = self {
            Some(*n)
        } else {
            None
        }
    }

    /// The number as a signed integer, when the value is an integer within
    /// the safe range. See [`Number::as_i64`].
    #[must_use]
    pub const fn as_i64(&self) -> Option<i64> {
        match self.as_number() {
            Some(n) => n.as_i64(),
            None => None,
        }
    }

    /// The number as an unsigned integer, when the value is a non-negative
    /// integer within the safe range. See [`Number::as_u64`].
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        self.as_number().and_then(Number::as_u64)
    }

    /// The number as a double, when the value is a number.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        self.as_number().map(Number::as_f64)
    }

    /// The text, when the value is a string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        if let Self::String(s) = self {
            Some(s)
        } else {
            None
        }
    }

    /// The elements, when the value is an array.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Value]> {
        if let Self::Array(items) = self {
            Some(items)
        } else {
            None
        }
    }

    /// The elements, for changing them in place, when the value is an array.
    #[must_use]
    pub const fn as_array_mut(&mut self) -> Option<&mut Vec<Value>> {
        if let Self::Array(items) = self {
            Some(items)
        } else {
            None
        }
    }

    /// The object, when the value is one.
    #[must_use]
    pub const fn as_object(&self) -> Option<&Object> {
        if let Self::Object(object) = self {
            Some(object)
        } else {
            None
        }
    }

    /// The object, for changing it in place, when the value is one.
    #[must_use]
    pub const fn as_object_mut(&mut self) -> Option<&mut Object> {
        if let Self::Object(object) = self {
            Some(object)
        } else {
            None
        }
    }

    /// The member called `name`, when the value is an object that has one.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.as_object().and_then(|object| object.get(name))
    }

    /// The member called `name`, for changing it in place.
    #[must_use]
    pub fn get_mut(&mut self, name: &str) -> Option<&mut Value> {
        self.as_object_mut().and_then(|object| object.get_mut(name))
    }

    /// The value a JSON Pointer (RFC 6901) refers to.
    ///
    /// The empty pointer is the value itself. Any other pointer starts with
    /// `/` and names one member or one array element per `/`. In a member
    /// name `~1` stands for `/` and `~0` for `~`. An array element is named
    /// by its index in decimal without leading zeros.
    ///
    /// Returns `None` when nothing is there, and also when the pointer is not
    /// well formed: one that does not start with `/`, a `~` that is not
    /// followed by `0` or `1`, or an index with a leading zero or a sign. The
    /// `-` that RFC 6901 gives to "the element after the last" names nothing
    /// that exists, so it finds nothing.
    #[must_use]
    pub fn pointer(&self, pointer: &str) -> Option<&Value> {
        if pointer.is_empty() {
            return Some(self);
        }
        pointer
            .strip_prefix('/')?
            .split('/')
            .try_fold(self, |value, token| {
                let token = unescape_token(token)?;
                match value {
                    Self::Object(object) => object.get(&token),
                    Self::Array(items) => items.get(array_index(&token)?),
                    Self::Null | Self::Bool(_) | Self::Number(_) | Self::String(_) => None,
                }
            })
    }

    /// The value a JSON Pointer refers to, for changing it in place. The
    /// rules are those of [`Value::pointer`].
    #[must_use]
    pub fn pointer_mut(&mut self, pointer: &str) -> Option<&mut Value> {
        if pointer.is_empty() {
            return Some(self);
        }
        pointer
            .strip_prefix('/')?
            .split('/')
            .try_fold(self, |value, token| {
                let token = unescape_token(token)?;
                match value {
                    Self::Object(object) => object.get_mut(&token),
                    Self::Array(items) => items.get_mut(array_index(&token)?),
                    Self::Null | Self::Bool(_) | Self::Number(_) | Self::String(_) => None,
                }
            })
    }

    /// What kind of value this is, for an error message.
    pub(crate) const fn kind(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Number(_) => "number",
            Self::String(_) => "string",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
        }
    }
}

/// Turns one reference token of a JSON Pointer back into the name it stands
/// for (RFC 6901 section 4).
///
/// The token is read once from left to right, so `~01` becomes `~1` and is
/// not unescaped a second time into `/`.
fn unescape_token(token: &str) -> Option<Cow<'_, str>> {
    if !token.contains('~') {
        return Some(Cow::Borrowed(token));
    }
    let mut name = String::with_capacity(token.len());
    let mut chars = token.chars();
    while let Some(c) = chars.next() {
        if c == '~' {
            match chars.next() {
                Some('0') => name.push('~'),
                Some('1') => name.push('/'),
                // RFC 6901 defines no other escape. A lenient reading here
                // would let two different pointers name the same member.
                Some(_) | None => return None,
            }
        } else {
            name.push(c);
        }
    }
    Some(Cow::Owned(name))
}

/// Reads a reference token as an array index (RFC 6901 section 4): `0`, or
/// digits that do not start with `0`.
fn array_index(token: &str) -> Option<usize> {
    let well_formed = token == "0"
        || (!token.starts_with('0') && !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()));
    if well_formed { token.parse().ok() } else { None }
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("Null"),
            Self::Bool(b) => write!(f, "Bool({b})"),
            Self::Number(n) => fmt::Debug::fmt(n, f),
            Self::String(s) => write!(f, "String({s:?})"),
            Self::Array(items) => {
                f.write_str("Array ")?;
                f.debug_list().entries(items).finish()
            }
            Self::Object(object) => {
                f.write_str("Object ")?;
                fmt::Debug::fmt(object, f)
            }
        }
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Self::Bool(b)
    }
}

impl From<Number> for Value {
    fn from(n: Number) -> Self {
        Self::Number(n)
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Self::String(s.to_owned())
    }
}

impl From<Vec<Value>> for Value {
    fn from(items: Vec<Value>) -> Self {
        Self::Array(items)
    }
}

impl From<Object> for Value {
    fn from(object: Object) -> Self {
        Self::Object(object)
    }
}

macro_rules! from_small_integer {
    ($($integer:ty),*) => {$(
        impl From<$integer> for Value {
            fn from(n: $integer) -> Self {
                Self::Number(Number::from(n))
            }
        }
    )*};
}

// The integer types whose every value is within the safe range. The wider
// ones go through `Number::from_i64` and `Number::from_u64`, which can fail.
from_small_integer!(i8, i16, i32, u8, u16, u32);

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        let mut inner = Object::new();
        inner.insert("", Value::from(0u8)).unwrap();
        inner.insert("a/b", Value::from(1u8)).unwrap();
        inner.insert("m~n", Value::from(2u8)).unwrap();
        inner.insert("~1", Value::from(3u8)).unwrap();
        inner.insert("01", Value::from(4u8)).unwrap();
        inner.insert("-", Value::from(5u8)).unwrap();
        let mut root = Object::new();
        root.insert(
            "list",
            Value::Array(vec![Value::from("zero"), Value::from("one"), Value::Null]),
        )
        .unwrap();
        root.insert("names", Value::Object(inner)).unwrap();
        root.insert("flag", Value::Bool(true)).unwrap();
        Value::Object(root)
    }

    #[test]
    fn accessors_answer_only_for_their_own_kind() {
        let values = [
            Value::Null,
            Value::Bool(true),
            Value::from(7u8),
            Value::from("text"),
            Value::Array(vec![]),
            Value::Object(Object::new()),
        ];
        let kinds: Vec<&str> = values.iter().map(Value::kind).collect();
        assert_eq!(kinds, ["null", "boolean", "number", "string", "array", "object"]);
        assert_eq!(values.iter().filter(|v| v.is_null()).count(), 1);
        assert_eq!(values.iter().filter(|v| v.as_bool().is_some()).count(), 1);
        assert_eq!(values.iter().filter(|v| v.as_number().is_some()).count(), 1);
        assert_eq!(values.iter().filter(|v| v.as_i64().is_some()).count(), 1);
        assert_eq!(values.iter().filter(|v| v.as_u64().is_some()).count(), 1);
        assert_eq!(values.iter().filter(|v| v.as_f64().is_some()).count(), 1);
        assert_eq!(values.iter().filter(|v| v.as_str().is_some()).count(), 1);
        assert_eq!(values.iter().filter(|v| v.as_array().is_some()).count(), 1);
        assert_eq!(values.iter().filter(|v| v.as_object().is_some()).count(), 1);
        assert_eq!(Value::default(), Value::Null);
    }

    #[test]
    fn number_accessors_follow_the_number() {
        assert_eq!(Value::from(-3i8).as_i64(), Some(-3));
        assert_eq!(Value::from(-3i8).as_u64(), None);
        assert_eq!(Value::from(3u32).as_u64(), Some(3));
        let half = Value::Number(Number::from_f64(0.5).unwrap());
        assert_eq!(half.as_i64(), None);
        assert_eq!(half.as_f64(), Some(0.5));
    }

    #[test]
    fn get_reads_a_member_of_an_object_and_nothing_else() {
        let value = sample();
        assert_eq!(value.get("flag"), Some(&Value::Bool(true)));
        assert_eq!(value.get("absent"), None);
        assert_eq!(Value::from("flag").get("flag"), None);
        assert_eq!(Value::Array(vec![Value::Null]).get("0"), None);
    }

    #[test]
    fn pointer_follows_rfc_6901() {
        let value = sample();
        assert_eq!(value.pointer(""), Some(&value));
        assert_eq!(value.pointer("/flag"), Some(&Value::Bool(true)));
        assert_eq!(value.pointer("/list/0"), Some(&Value::from("zero")));
        assert_eq!(value.pointer("/list/2"), Some(&Value::Null));
        assert_eq!(value.pointer("/names/"), Some(&Value::from(0u8)));
        assert_eq!(value.pointer("/names/a~1b"), Some(&Value::from(1u8)));
        assert_eq!(value.pointer("/names/m~0n"), Some(&Value::from(2u8)));
        // Read once, left to right: "~01" is "~1", not "/".
        assert_eq!(value.pointer("/names/~01"), Some(&Value::from(3u8)));
        // In an object "01" and "-" are ordinary names.
        assert_eq!(value.pointer("/names/01"), Some(&Value::from(4u8)));
        assert_eq!(value.pointer("/names/-"), Some(&Value::from(5u8)));
    }

    #[test]
    fn pointer_finds_nothing_for_absent_or_malformed_references() {
        let value = sample();
        for pointer in [
            "flag",        // does not start with '/'
            "/absent",     // no such member
            "/flag/x",     // a boolean has no members
            "/list/3",     // past the end
            "/list/-",     // "after the last element" does not exist
            "/list/01",    // leading zero
            "/list/+1",    // sign
            "/list/1.0",   // not an index
            "/list/",      // empty index
            "/list/ 1",    // whitespace
            "/names/a~2b", // undefined escape
            "/names/a~",   // unfinished escape
            "/names/a/b",  // '/' in a name must be written "~1"
            "/list/99999999999999999999999999",
        ] {
            assert_eq!(value.pointer(pointer), None, "{pointer:?}");
        }
    }

    #[test]
    fn pointer_mut_reaches_the_same_place() {
        let mut value = sample();
        *value.pointer_mut("/list/1").unwrap() = Value::from("uno");
        assert_eq!(value.pointer("/list/1"), Some(&Value::from("uno")));
        *value.pointer_mut("/names/a~1b").unwrap() = Value::Null;
        assert_eq!(value.pointer("/names/a~1b"), Some(&Value::Null));
        assert!(value.pointer_mut("/list/-").is_none());
        assert!(value.pointer_mut("list").is_none());
        *value.pointer_mut("").unwrap() = Value::Null;
        assert!(value.is_null());
    }

    #[test]
    fn mutable_accessors_change_the_value() {
        let mut value = sample();
        *value.get_mut("flag").unwrap() = Value::Bool(false);
        assert_eq!(value.get("flag"), Some(&Value::Bool(false)));
        value
            .get_mut("list")
            .and_then(Value::as_array_mut)
            .unwrap()
            .push(Value::from(1u8));
        assert_eq!(value.get("list").and_then(Value::as_array).unwrap().len(), 4);
        value
            .as_object_mut()
            .unwrap()
            .insert("new", Value::Null)
            .unwrap();
        assert_eq!(value.get("new"), Some(&Value::Null));
    }

    #[test]
    fn debug_names_each_kind() {
        let value = Value::Array(vec![
            Value::Null,
            Value::Bool(false),
            Value::from(1u8),
            Value::from("a\n"),
            Value::Object(Object::single("k", Value::Null)),
        ]);
        assert_eq!(
            format!("{value:?}"),
            "Array [Null, Bool(false), Number(1), String(\"a\\n\"), Object {\"k\": Null}]"
        );
    }
}
