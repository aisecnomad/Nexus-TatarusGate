//! Small helpers for building JSON values with fixed member names.

use tatarus_canon::{Number, Object, Value};

/// Adds a member to an object that is being built from literal names.
///
/// The names at every call site are string literals chosen by this crate, so
/// a repeat is a bug in this crate and not something a peer can cause. When it
/// happens the first value is kept: the member that was written first is the
/// one a reader of the code sees first, and nothing a peer sent is chosen over
/// anything else.
pub(crate) fn put(object: &mut Object, name: &str, value: Value) {
    // A repeat is refused by the object and the first value stays.
    let _ignored: Result<(), tatarus_canon::DuplicateKey> = object.insert(name, value);
}

/// An object with the given members.
pub(crate) fn object<const N: usize>(members: [(&str, Value); N]) -> Object {
    let mut object = Object::new();
    for (name, value) in members {
        put(&mut object, name, value);
    }
    object
}

/// A string value.
pub(crate) fn text(s: &str) -> Value {
    Value::String(s.to_owned())
}

/// A non-negative integer value that fits a `u32`.
pub(crate) fn uint(n: u32) -> Value {
    Value::from(n)
}

/// An integer value. Returns `null` for an integer outside the safe range,
/// which no caller in this crate produces.
pub(crate) fn int(n: i64) -> Value {
    match Number::from_i64(n) {
        Ok(number) => Value::Number(number),
        Err(_) => Value::Null,
    }
}
