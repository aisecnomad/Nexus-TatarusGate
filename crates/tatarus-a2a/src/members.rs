//! Reading a JSON object one member at a time, and refusing what is left.
//!
//! A request that a gateway and a backend read differently is how a gateway
//! comes to authorise one call and forward another. The backends behind this
//! crate are lenient in three ways that matter:
//!
//! * the Python reference implementation accepts the protobuf field name
//!   (`task_id`) wherever it accepts the JSON name (`taskId`), in both
//!   protocol forms;
//! * it ignores a member it does not know;
//! * a `null`, an empty string and an absent member are the same thing to it.
//!
//! So [`Members`] takes each member by its one exact name, treats `null` and
//! an empty string as the bad values they are, and [`Members::finish`]
//! refuses the request if any member was not taken. After that, there is
//! exactly one way to write each request, and every reader of the request
//! agrees on what it says.

use tatarus_canon::{Object, Value};

use crate::error::RequestError;

/// An object whose members are taken by name.
#[derive(Debug)]
pub(crate) struct Members {
    object: Object,
}

impl Members {
    pub(crate) const fn new(object: Object) -> Self {
        Self { object }
    }

    /// Removes a member and hands back its value, whatever it is.
    pub(crate) fn take(&mut self, name: &'static str) -> Option<Value> {
        self.object.remove(name)
    }

    /// A string that identifies something: not empty, within `max_bytes`, with
    /// no control character and no white space in it.
    pub(crate) fn identifier(
        &mut self,
        name: &'static str,
        max_bytes: usize,
    ) -> Result<Option<String>, RequestError> {
        match self.take(name) {
            None => Ok(None),
            Some(value) => identifier_value(&value, name, max_bytes).map(Some),
        }
    }

    /// As [`Members::identifier`], for a member the operation needs.
    pub(crate) fn required_identifier(
        &mut self,
        name: &'static str,
        max_bytes: usize,
    ) -> Result<String, RequestError> {
        self.identifier(name, max_bytes)?
            .ok_or(RequestError::MissingMember(name))
    }

    /// A string of any content, within `max_bytes`, that is not empty.
    pub(crate) fn text(
        &mut self,
        name: &'static str,
        max_bytes: usize,
    ) -> Result<Option<String>, RequestError> {
        match self.take(name) {
            None => Ok(None),
            Some(value) => text_value(&value, name, max_bytes).map(Some),
        }
    }

    /// As [`Members::text`], for a member the operation needs.
    pub(crate) fn required_text(
        &mut self,
        name: &'static str,
        max_bytes: usize,
    ) -> Result<String, RequestError> {
        self.text(name, max_bytes)?
            .ok_or(RequestError::MissingMember(name))
    }

    /// A boolean.
    pub(crate) fn boolean(&mut self, name: &'static str) -> Result<Option<bool>, RequestError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Bool(flag)) => Ok(Some(flag)),
            Some(
                Value::Null
                | Value::Number(_)
                | Value::String(_)
                | Value::Array(_)
                | Value::Object(_),
            ) => Err(RequestError::BadMember(name)),
        }
    }

    /// An integer in `min..=max`, written as an integer.
    pub(crate) fn integer(
        &mut self,
        name: &'static str,
        min: i64,
        max: i64,
    ) -> Result<Option<i64>, RequestError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Number(number)) => match number.as_i64() {
                Some(n) if (min..=max).contains(&n) => Ok(Some(n)),
                Some(_) | None => Err(RequestError::BadMember(name)),
            },
            Some(
                Value::Null
                | Value::Bool(_)
                | Value::String(_)
                | Value::Array(_)
                | Value::Object(_),
            ) => Err(RequestError::BadMember(name)),
        }
    }

    /// An object whose own members the caller reads.
    pub(crate) fn object(&mut self, name: &'static str) -> Result<Option<Members>, RequestError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Object(object)) => Ok(Some(Members::new(object))),
            Some(
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::String(_)
                | Value::Array(_),
            ) => Err(RequestError::BadMember(name)),
        }
    }

    /// As [`Members::object`], for a member the operation needs.
    pub(crate) fn required_object(&mut self, name: &'static str) -> Result<Members, RequestError> {
        self.object(name)?.ok_or(RequestError::MissingMember(name))
    }

    /// A free-form object (`metadata`), kept as it is. Its size and depth are
    /// already bounded by the limits the whole body was read under.
    pub(crate) fn free_object(
        &mut self,
        name: &'static str,
    ) -> Result<Option<Object>, RequestError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Object(object)) => Ok(Some(object)),
            Some(
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::String(_)
                | Value::Array(_),
            ) => Err(RequestError::BadMember(name)),
        }
    }

    /// An array, in whose elements the caller is interested. The array holds
    /// at least one element and at most `max_items`.
    pub(crate) fn array(
        &mut self,
        name: &'static str,
        max_items: usize,
    ) -> Result<Option<Vec<Value>>, RequestError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Array(items)) if !items.is_empty() && items.len() <= max_items => {
                Ok(Some(items))
            }
            Some(
                Value::Array(_)
                | Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::String(_)
                | Value::Object(_),
            ) => Err(RequestError::BadMember(name)),
        }
    }

    /// An array of identifiers, none of them empty and none repeated.
    pub(crate) fn identifier_list(
        &mut self,
        name: &'static str,
        max_items: usize,
        max_bytes: usize,
    ) -> Result<Vec<String>, RequestError> {
        let Some(items) = self.array(name, max_items)? else {
            return Ok(Vec::new());
        };
        let mut seen = Vec::with_capacity(items.len());
        for item in &items {
            let identifier = identifier_value(item, name, max_bytes)?;
            if seen.contains(&identifier) {
                return Err(RequestError::BadMember(name));
            }
            seen.push(identifier);
        }
        Ok(seen)
    }

    /// An array of strings of any content, none of them empty.
    pub(crate) fn text_list(
        &mut self,
        name: &'static str,
        max_items: usize,
        max_bytes: usize,
    ) -> Result<Vec<String>, RequestError> {
        let Some(items) = self.array(name, max_items)? else {
            return Ok(Vec::new());
        };
        items
            .iter()
            .map(|item| text_value(item, name, max_bytes))
            .collect()
    }

    /// Succeeds only when every member has been taken.
    ///
    /// The name of a member that was left is not reported: it came from the
    /// client.
    pub(crate) fn finish(self) -> Result<(), RequestError> {
        if self.object.is_empty() {
            Ok(())
        } else {
            Err(RequestError::UnexpectedMember)
        }
    }
}

fn identifier_value(
    value: &Value,
    name: &'static str,
    max_bytes: usize,
) -> Result<String, RequestError> {
    let text = text_value(value, name, max_bytes)?;
    if text.chars().any(|c| c.is_control() || c.is_whitespace()) {
        Err(RequestError::BadMember(name))
    } else {
        Ok(text)
    }
}

fn text_value(value: &Value, name: &'static str, max_bytes: usize) -> Result<String, RequestError> {
    match value {
        Value::String(text) if !text.is_empty() && text.len() <= max_bytes => Ok(text.clone()),
        Value::String(_)
        | Value::Null
        | Value::Bool(_)
        | Value::Number(_)
        | Value::Array(_)
        | Value::Object(_) => Err(RequestError::BadMember(name)),
    }
}

#[cfg(test)]
mod tests {
    use tatarus_canon::{Limits, parse};

    use super::*;

    fn members(json: &str) -> Members {
        match parse(json.as_bytes(), &Limits::DEFAULT) {
            Ok(Value::Object(object)) => Members::new(object),
            other => panic!("not an object: {other:?}"),
        }
    }

    #[test]
    fn a_member_is_taken_once_and_what_is_left_is_refused() {
        let mut m = members(r#"{"a":"x","b":"y"}"#);
        assert_eq!(m.identifier("a", 8), Ok(Some("x".to_owned())));
        assert_eq!(m.identifier("a", 8), Ok(None));
        assert_eq!(m.finish(), Err(RequestError::UnexpectedMember));
        let mut m = members(r#"{"a":"x"}"#);
        assert_eq!(m.identifier("a", 8), Ok(Some("x".to_owned())));
        assert_eq!(m.finish(), Ok(()));
    }

    #[test]
    fn the_protobuf_spelling_of_a_name_is_a_member_of_its_own_and_is_left_over() {
        let mut m = members(r#"{"task_id":"victim"}"#);
        assert_eq!(m.identifier("taskId", 256), Ok(None));
        assert_eq!(m.finish(), Err(RequestError::UnexpectedMember));
    }

    #[test]
    fn null_and_the_empty_string_are_not_absence() {
        for json in [r#"{"a":null}"#, r#"{"a":""}"#] {
            let mut m = members(json);
            assert_eq!(
                m.identifier("a", 8),
                Err(RequestError::BadMember("a")),
                "{json}"
            );
            let mut m = members(json);
            assert_eq!(m.text("a", 8), Err(RequestError::BadMember("a")), "{json}");
        }
    }

    #[test]
    fn an_identifier_has_no_control_character_and_no_white_space() {
        for bad in [
            "a b",
            " a",
            "a ",
            "a\\tb",
            "a\\nb",
            "a\\u0000b",
            "a\\u007fb",
            "a\\u00a0b",
            "a\\u2003b",
            "a\\u2028b",
            "a\\u0085b",
        ] {
            let mut m = members(&format!(r#"{{"a":"{bad}"}}"#));
            assert_eq!(
                m.identifier("a", 64),
                Err(RequestError::BadMember("a")),
                "{bad}"
            );
        }
        for good in [
            "a",
            "task-1",
            "3f2b1c0e-7d6a-4b5c-9e8f-0a1b2c3d4e5f",
            "a/b:c",
            "é",
            "日本",
        ] {
            let mut m = members(&format!(r#"{{"a":"{good}"}}"#));
            assert_eq!(m.identifier("a", 64), Ok(Some(good.to_owned())), "{good}");
        }
    }

    #[test]
    fn a_string_is_held_to_its_length_in_bytes() {
        let mut m = members(r#"{"a":"abcd"}"#);
        assert_eq!(m.identifier("a", 4), Ok(Some("abcd".to_owned())));
        let mut m = members(r#"{"a":"abcde"}"#);
        assert_eq!(m.identifier("a", 4), Err(RequestError::BadMember("a")));
        // Two characters, four bytes.
        let mut m = members(r#"{"a":"éé"}"#);
        assert_eq!(m.identifier("a", 4), Ok(Some("éé".to_owned())));
        assert_eq!(
            members(r#"{"a":"éé"}"#).identifier("a", 3),
            Err(RequestError::BadMember("a"))
        );
    }

    #[test]
    fn a_missing_required_member_is_named() {
        let mut m = members("{}");
        assert_eq!(
            m.required_identifier("id", 8),
            Err(RequestError::MissingMember("id"))
        );
        assert_eq!(
            m.required_text("text", 8),
            Err(RequestError::MissingMember("text"))
        );
        assert!(matches!(
            m.required_object("message"),
            Err(RequestError::MissingMember("message"))
        ));
    }

    #[test]
    fn integers_are_read_as_integers_inside_their_range() {
        for (json, expected) in [
            (r#"{"n":0}"#, Ok(Some(0))),
            (r#"{"n":100}"#, Ok(Some(100))),
            (r#"{"n":101}"#, Err(RequestError::BadMember("n"))),
            (r#"{"n":-1}"#, Err(RequestError::BadMember("n"))),
            (r#"{"n":1.5}"#, Err(RequestError::BadMember("n"))),
            (r#"{"n":"5"}"#, Err(RequestError::BadMember("n"))),
            (r#"{"n":null}"#, Err(RequestError::BadMember("n"))),
            (r#"{"n":true}"#, Err(RequestError::BadMember("n"))),
            (r#"{}"#, Ok(None)),
        ] {
            assert_eq!(members(json).integer("n", 0, 100), expected, "{json}");
        }
    }

    #[test]
    fn booleans_are_booleans() {
        assert_eq!(members(r#"{"b":true}"#).boolean("b"), Ok(Some(true)));
        assert_eq!(members(r#"{"b":false}"#).boolean("b"), Ok(Some(false)));
        for json in [
            r#"{"b":1}"#,
            r#"{"b":"true"}"#,
            r#"{"b":null}"#,
            r#"{"b":[]}"#,
        ] {
            assert_eq!(
                members(json).boolean("b"),
                Err(RequestError::BadMember("b")),
                "{json}"
            );
        }
    }

    #[test]
    fn lists_have_at_least_one_element_and_no_more_than_the_limit() {
        assert_eq!(
            members(r#"{"l":["a"]}"#).identifier_list("l", 2, 8),
            Ok(vec!["a".to_owned()])
        );
        assert_eq!(members("{}").identifier_list("l", 2, 8), Ok(vec![]));
        for json in [
            r#"{"l":[]}"#,
            r#"{"l":["a","b","c"]}"#,
            r#"{"l":["a","a"]}"#,
            r#"{"l":[1]}"#,
            r#"{"l":"a"}"#,
            r#"{"l":null}"#,
            r#"{"l":[""]}"#,
            r#"{"l":["a b"]}"#,
        ] {
            assert_eq!(
                members(json).identifier_list("l", 2, 8),
                Err(RequestError::BadMember("l")),
                "{json}"
            );
        }
    }

    #[test]
    fn a_free_object_is_kept_whole() {
        let mut m = members(r#"{"metadata":{"x":[1,2,{"y":null}]}}"#);
        let kept = m.free_object("metadata").unwrap().unwrap();
        assert_eq!(kept.len(), 1);
        for json in [
            r#"{"metadata":null}"#,
            r#"{"metadata":[]}"#,
            r#"{"metadata":"x"}"#,
        ] {
            assert_eq!(
                members(json).free_object("metadata").unwrap_err(),
                RequestError::BadMember("metadata"),
                "{json}"
            );
        }
    }
}
