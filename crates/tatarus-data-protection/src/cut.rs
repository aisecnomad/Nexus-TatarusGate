//! Taking values out of text and out of JSON (`DAT-015`, `DAT-035`,
//! `DAT-036`).
//!
//! What stands in for a value is a fixed string that depends on the kind of
//! value and on nothing else: not on the value, its length, a hash of it or a
//! counter. A placeholder that carried any of those would be a second copy of
//! the value, a small one that can be searched for. Credentials of every kind
//! share one placeholder, so that a reader of the cut text learns that
//! something was removed and not which format it was.

use serde_json::{Map, Value};
use thiserror::Error;

use crate::limits::Limits;
use crate::locate::{Class, Found, Kind};

/// What stands in for a credential.
pub const CREDENTIAL_PLACEHOLDER: &str = "[removed:credential]";

/// What stands in for a value of `kind`.
#[must_use]
pub const fn placeholder(kind: Kind) -> &'static str {
    match kind {
        Kind::Email => "[redacted:email]",
        Kind::PaymentCard => "[redacted:payment_card]",
        Kind::Iban => "[redacted:iban]",
        Kind::NationalId => "[redacted:national_id]",
        Kind::NamedEntity => "[redacted:named_entity]",
        Kind::PrivateKey
        | Kind::CloudAccessKey
        | Kind::ApiToken
        | Kind::Jwt
        | Kind::BearerToken
        | Kind::ConnectionPassword
        | Kind::AssignedSecret => CREDENTIAL_PLACEHOLDER,
    }
}

/// Text with values taken out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    /// The text with a placeholder where each value was.
    pub text: String,
    /// The kind of each range that was replaced, in order. Where findings
    /// overlap, a range is one cut and takes the kind of a credential if it
    /// holds one, and otherwise of its first finding.
    pub kinds: Vec<Kind>,
}

/// A span did not lie on the text it was said to be in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("a span is empty, past the end of the text or inside a character")]
pub struct InvalidSpan;

/// Replaces the personal data (when `personal`) and the credentials (when
/// `secret`) in `found` by placeholders. Findings that overlap or touch are
/// one cut. Findings of a class that is not asked for are left in place.
///
/// # Errors
/// [`InvalidSpan`] when a span to be cut is empty, ends past the text or has
/// an end inside a character. Nothing is cut then: a span that cannot be
/// trusted is a span that may have missed the value.
pub fn cut_text(
    text: &str,
    found: &[Found],
    personal: bool,
    secret: bool,
) -> Result<Cut, InvalidSpan> {
    let mut spans: Vec<Found> = found
        .iter()
        .copied()
        .filter(|f| match f.kind.class() {
            Class::Personal => personal,
            Class::Secret => secret,
        })
        .collect();
    for f in &spans {
        if f.start >= f.end
            || f.end > text.len()
            || !text.is_char_boundary(f.start)
            || !text.is_char_boundary(f.end)
        {
            return Err(InvalidSpan);
        }
    }
    spans.sort_by_key(|f| (f.start, f.end));

    let mut merged: Vec<(usize, usize, Kind)> = Vec::new();
    for f in spans {
        match merged.last_mut() {
            Some(last) if f.start <= last.1 => {
                last.1 = last.1.max(f.end);
                if f.kind.class() == Class::Secret && last.2.class() == Class::Personal {
                    last.2 = f.kind;
                }
            }
            _ => merged.push((f.start, f.end, f.kind)),
        }
    }

    let mut out = String::with_capacity(text.len());
    let mut kinds = Vec::with_capacity(merged.len());
    let mut position = 0usize;
    for (start, end, kind) in merged {
        out.push_str(text.get(position..start).ok_or(InvalidSpan)?);
        out.push_str(placeholder(kind));
        kinds.push(kind);
        position = end;
    }
    out.push_str(text.get(position..).ok_or(InvalidSpan)?);
    Ok(Cut { text: out, kinds })
}

/// What a piece of text in a JSON value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeafKind {
    /// The name of a member of an object.
    Key,
    /// A string value.
    Text,
    /// A number, read as the text it is written as.
    Number,
}

/// Why a JSON value was not walked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub(crate) enum WalkError {
    /// More text than the limit.
    #[error("the content holds more text than the limit")]
    Bytes,
    /// Nested deeper than the limit.
    #[error("the content is nested deeper than the limit")]
    Depth,
    /// More values than the limit.
    #[error("the content holds more values than the limit")]
    Nodes,
}

struct State<'a> {
    limits: &'a Limits,
    nodes: usize,
    bytes: usize,
}

impl State<'_> {
    fn node(&mut self) -> Result<(), WalkError> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > self.limits.max_nodes() {
            return Err(WalkError::Nodes);
        }
        Ok(())
    }

    fn charge(&mut self, bytes: usize) -> Result<(), WalkError> {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > self.limits.max_bytes() {
            return Err(WalkError::Bytes);
        }
        Ok(())
    }
}

/// A key that is not yet in `map`: `base`, or `base#2`, `base#3`, and so on.
/// Two keys that were different before a cut can be the same after it.
fn unique_key(map: &Map<String, Value>, base: String) -> String {
    if !map.contains_key(&base) {
        return base;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base}#{n}");
        if !map.contains_key(&candidate) {
            return candidate;
        }
        n = n.saturating_add(1);
    }
}

fn walk(
    value: &Value,
    depth: usize,
    state: &mut State<'_>,
    f: &mut dyn FnMut(LeafKind, &str) -> Option<String>,
) -> Result<Value, WalkError> {
    state.node()?;
    match value {
        Value::Null | Value::Bool(_) => Ok(value.clone()),
        Value::Number(n) => {
            let text = n.to_string();
            state.charge(text.len())?;
            Ok(match f(LeafKind::Number, &text) {
                Some(replacement) => Value::String(replacement),
                None => value.clone(),
            })
        }
        Value::String(s) => {
            state.charge(s.len())?;
            Ok(match f(LeafKind::Text, s) {
                Some(replacement) => Value::String(replacement),
                None => value.clone(),
            })
        }
        Value::Array(items) => {
            if depth >= state.limits.max_depth() {
                return Err(WalkError::Depth);
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(walk(item, depth.saturating_add(1), state, f)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            if depth >= state.limits.max_depth() {
                return Err(WalkError::Depth);
            }
            let mut out = Map::new();
            for (key, member) in map {
                state.node()?;
                state.charge(key.len())?;
                let new_key = f(LeafKind::Key, key).unwrap_or_else(|| key.clone());
                let new_member = walk(member, depth.saturating_add(1), state, f)?;
                let new_key = unique_key(&out, new_key);
                out.insert(new_key, new_member);
            }
            Ok(Value::Object(out))
        }
    }
}

/// Walks `value` in a fixed order, calls `f` with every key, string and
/// number as the text it is, and builds a copy in which each text for which
/// `f` returned a replacement is replaced. A number that is replaced becomes a
/// string.
///
/// Two walks of the same value call `f` for the same texts in the same order,
/// which is how a first walk collects the texts and a second puts the cut
/// ones back.
///
/// # Errors
/// [`WalkError`] when the value is bigger or deeper than `limits` allow.
pub(crate) fn transform(
    value: &Value,
    limits: &Limits,
    f: &mut dyn FnMut(LeafKind, &str) -> Option<String>,
) -> Result<Value, WalkError> {
    let mut state = State {
        limits,
        nodes: 0,
        bytes: 0,
    };
    walk(value, 0, &mut state, f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn f(kind: Kind, start: usize, end: usize) -> Found {
        Found { kind, start, end }
    }

    #[test]
    fn a_value_is_replaced_by_the_fixed_text_of_its_kind() {
        let text = "mail a@b.co now";
        let cut = cut_text(text, &[f(Kind::Email, 5, 11)], true, true).unwrap();
        assert_eq!(cut.text, "mail [redacted:email] now");
        assert_eq!(cut.kinds, [Kind::Email]);
    }

    #[test]
    fn the_placeholder_depends_on_the_kind_and_nothing_else() {
        let a = cut_text(
            "x 4111111111111111 y",
            &[f(Kind::PaymentCard, 2, 18)],
            true,
            true,
        )
        .unwrap();
        let b = cut_text(
            "x 5555555555554444 y",
            &[f(Kind::PaymentCard, 2, 18)],
            true,
            true,
        )
        .unwrap();
        let c = cut_text(
            "x 378282246310005 y",
            &[f(Kind::PaymentCard, 2, 17)],
            true,
            true,
        )
        .unwrap();
        assert_eq!(a.text, "x [redacted:payment_card] y");
        assert_eq!(a.text, b.text);
        assert_eq!(a.text, c.text);
    }

    #[test]
    fn every_credential_kind_has_the_same_placeholder() {
        for kind in [
            Kind::PrivateKey,
            Kind::CloudAccessKey,
            Kind::ApiToken,
            Kind::Jwt,
            Kind::BearerToken,
            Kind::ConnectionPassword,
            Kind::AssignedSecret,
        ] {
            assert_eq!(placeholder(kind), CREDENTIAL_PLACEHOLDER, "{kind:?}");
        }
    }

    #[test]
    fn every_personal_kind_has_its_own_placeholder() {
        let all: std::collections::BTreeSet<_> = [
            Kind::Email,
            Kind::PaymentCard,
            Kind::Iban,
            Kind::NationalId,
            Kind::NamedEntity,
        ]
        .into_iter()
        .map(placeholder)
        .collect();
        assert_eq!(all.len(), 5);
        assert!(!all.contains(CREDENTIAL_PLACEHOLDER));
    }

    #[test]
    fn overlapping_and_touching_findings_are_one_cut() {
        let text = "0123456789";
        let cut = cut_text(
            text,
            &[
                f(Kind::Email, 1, 4),
                f(Kind::Email, 3, 6),
                f(Kind::Email, 6, 8),
            ],
            true,
            true,
        )
        .unwrap();
        assert_eq!(cut.text, "0[redacted:email]89");
        assert_eq!(cut.kinds, [Kind::Email]);
    }

    #[test]
    fn a_credential_inside_personal_data_makes_the_cut_a_credential() {
        let text = "postgres://u:p@x.example";
        let cut = cut_text(
            text,
            &[f(Kind::Email, 11, 24), f(Kind::ConnectionPassword, 13, 14)],
            true,
            true,
        )
        .unwrap();
        assert_eq!(cut.text, "postgres://[removed:credential]");
        assert_eq!(cut.kinds, [Kind::ConnectionPassword]);
    }

    #[test]
    fn a_class_that_is_not_asked_for_is_left_in_place() {
        let text = "a@b.co and AKIAIOSFODNN7EXAMPLE";
        let found = [f(Kind::Email, 0, 6), f(Kind::CloudAccessKey, 11, 31)];
        let personal_only = cut_text(text, &found, true, false).unwrap();
        assert_eq!(
            personal_only.text,
            "[redacted:email] and AKIAIOSFODNN7EXAMPLE"
        );
        let secret_only = cut_text(text, &found, false, true).unwrap();
        assert_eq!(secret_only.text, "a@b.co and [removed:credential]");
        let neither = cut_text(text, &found, false, false).unwrap();
        assert_eq!(neither.text, text);
        assert!(neither.kinds.is_empty());
    }

    #[test]
    fn a_span_that_cannot_be_trusted_cuts_nothing() {
        let text = "héllo wörld";
        // Inside the two-byte `é`.
        assert_eq!(
            cut_text(text, &[f(Kind::Email, 2, 4)], true, true),
            Err(InvalidSpan)
        );
        assert_eq!(
            cut_text(text, &[f(Kind::Email, 0, 99)], true, true),
            Err(InvalidSpan)
        );
        assert_eq!(
            cut_text(text, &[f(Kind::Email, 3, 3)], true, true),
            Err(InvalidSpan)
        );
        assert_eq!(
            cut_text(text, &[f(Kind::Email, 4, 3)], true, true),
            Err(InvalidSpan)
        );
        // A bad span of a class that is not cut is not looked at.
        assert!(cut_text(text, &[f(Kind::Email, 2, 4)], false, true).is_ok());
    }

    #[test]
    fn cutting_nothing_returns_the_text() {
        let cut = cut_text("plain", &[], true, true).unwrap();
        assert_eq!(cut.text, "plain");
        assert!(cut.kinds.is_empty());
    }

    // ---- JSON

    fn collect(value: &Value, limits: &Limits) -> Result<Vec<(LeafKind, String)>, WalkError> {
        let mut seen = Vec::new();
        transform(value, limits, &mut |kind, text| {
            seen.push((kind, text.to_owned()));
            None
        })?;
        Ok(seen)
    }

    #[test]
    fn every_key_string_and_number_is_visited_in_a_fixed_order() {
        // One member at each level, so that the order does not depend on how
        // `serde_json` keeps the members of an object.
        let value = json!({"k": ["x", 7, null, true, {"m": "y"}]});
        let seen = collect(&value, &Limits::DEFAULT).unwrap();
        assert_eq!(
            seen,
            [
                (LeafKind::Key, "k".to_owned()),
                (LeafKind::Text, "x".to_owned()),
                (LeafKind::Number, "7".to_owned()),
                (LeafKind::Key, "m".to_owned()),
                (LeafKind::Text, "y".to_owned()),
            ]
        );
    }

    #[test]
    fn the_members_of_an_object_are_walked_in_one_order_whichever_it_is() {
        // The `Map` of `serde_json` is sorted by key unless some crate in the
        // build switches on `preserve_order`, as the workspace does, and then
        // it is in the order of insertion. Which of the two is no matter: what
        // the pipeline needs is that one value is walked in one order every
        // time, that nothing is visited twice or missed, and that a key comes
        // before what is in its value.
        let value = json!({"b": ["x", 7, null, true], "a": {"c": "y"}});
        let seen = collect(&value, &Limits::DEFAULT).unwrap();
        assert_eq!(seen, collect(&value, &Limits::DEFAULT).unwrap());
        assert_eq!(seen.len(), 6);
        let at = |kind: LeafKind, text: &str| {
            seen.iter()
                .position(|(k, t)| *k == kind && t == text)
                .unwrap()
        };
        assert!(at(LeafKind::Key, "a") < at(LeafKind::Key, "c"));
        assert!(at(LeafKind::Key, "c") < at(LeafKind::Text, "y"));
        assert!(at(LeafKind::Key, "b") < at(LeafKind::Text, "x"));
        assert!(at(LeafKind::Text, "x") < at(LeafKind::Number, "7"));
    }

    #[test]
    fn a_walk_that_replaces_nothing_gives_back_the_same_value() {
        let value = json!({"a": [1, 2.5, "s", null, false], "b": {"c": {}}, "d": []});
        let copy = transform(&value, &Limits::DEFAULT, &mut |_, _| None).unwrap();
        assert_eq!(copy, value);
    }

    #[test]
    fn a_replaced_text_replaces_the_string_key_or_number_it_came_from() {
        let value = json!({"k@e.co": ["s@e.co", 12345], "n": 1});
        let out = transform(&value, &Limits::DEFAULT, &mut |kind, text| {
            (text.contains('@') || (kind == LeafKind::Number && text == "12345"))
                .then(|| "X".to_owned())
        })
        .unwrap();
        assert_eq!(out, json!({"X": ["X", "X"], "n": 1}));
    }

    #[test]
    fn two_keys_that_become_the_same_stay_two_members() {
        let value = json!({"a@e.co": 1, "b@e.co": 2, "c@e.co": 3});
        let out = transform(&value, &Limits::DEFAULT, &mut |kind, _| {
            (kind == LeafKind::Key).then(|| "[redacted:email]".to_owned())
        })
        .unwrap();
        let map = out.as_object().unwrap();
        assert_eq!(map.len(), 3);
        let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "[redacted:email]",
                "[redacted:email]#2",
                "[redacted:email]#3"
            ]
        );
        let mut values: Vec<i64> = map.values().map(|v| v.as_i64().unwrap()).collect();
        values.sort_unstable();
        assert_eq!(values, [1, 2, 3]);
    }

    #[test]
    fn a_key_that_becomes_another_key_that_is_there_stays_a_member() {
        let value = json!({"X": 1, "a@e.co": 2});
        let out = transform(&value, &Limits::DEFAULT, &mut |kind, text| {
            (kind == LeafKind::Key && text.contains('@')).then(|| "X".to_owned())
        })
        .unwrap();
        assert_eq!(out.as_object().unwrap().len(), 2);
    }

    #[test]
    fn content_over_a_limit_is_not_walked() {
        let limits = Limits::new(10, 4, 5, 10).unwrap();
        assert_eq!(
            collect(&json!("abcdefghijk"), &limits),
            Err(WalkError::Bytes)
        );
        assert_eq!(
            collect(&json!({"abcdef": "abcdef"}), &limits),
            Err(WalkError::Bytes)
        );
        assert_eq!(collect(&json!([[[[[1]]]]]), &limits), Err(WalkError::Depth));
        assert_eq!(
            collect(&json!([1, 2, 3, 4, 5, 6]), &limits),
            Err(WalkError::Nodes)
        );
        assert_eq!(
            collect(&json!({"a": 1, "b": 2, "c": 3}), &limits),
            Err(WalkError::Nodes)
        );
        assert!(collect(&json!([1, 2, 3]), &limits).is_ok());
    }

    #[test]
    fn nesting_at_the_limit_is_walked_and_one_deeper_is_not() {
        let limits = Limits::new(1000, 3, 100, 10).unwrap();
        assert!(collect(&json!([[[1]]]), &limits).is_ok());
        assert_eq!(collect(&json!([[[[1]]]]), &limits), Err(WalkError::Depth));
        assert!(collect(&json!({"a": {"b": {"c": 1}}}), &limits).is_ok());
        assert_eq!(
            collect(&json!({"a": {"b": {"c": {"d": 1}}}}), &limits),
            Err(WalkError::Depth)
        );
    }

    #[test]
    fn a_value_nested_far_deeper_than_the_stack_is_refused_not_walked() {
        let mut value = json!(1);
        for _ in 0..10_000 {
            value = Value::Array(vec![value]);
        }
        assert_eq!(collect(&value, &Limits::DEFAULT), Err(WalkError::Depth));
        // Dropping it is the caller's affair; flatten it so the test's own
        // drop does not recurse 10,000 deep either.
        let mut current = value;
        while let Value::Array(mut items) = current {
            current = items.pop().unwrap_or(Value::Null);
        }
    }
}
