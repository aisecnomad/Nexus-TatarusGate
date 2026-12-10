//! Taking values out of text and out of JSON (`DAT-015`, `DAT-035`,
//! `DAT-036`).
//!
//! What stands in for a value is a fixed string that depends on the kind of
//! value and on nothing else: not on the value, its length, a hash of it or a
//! counter. A placeholder that carried any of those would be a second copy of
//! the value, a small one that can be searched for. Credentials of every kind
//! share one placeholder, so that a reader of the cut text learns that
//! something was removed and not which format it was.

use std::collections::HashMap;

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

/// The text as a service other than this crate may be shown it: with each
/// credential in `found` overwritten by `*` bytes, as many as the credential
/// had, so that every offset in the text stays where it was. `None` when
/// `found` holds no credential, and then the text itself is the answer.
///
/// Only credentials are overwritten. A service that looks for names has to
/// be given the personal data it looks through, but nothing it does needs a
/// credential, and a credential it was given is a copy that this crate
/// neither made nor can take back.
///
/// # Errors
/// [`InvalidSpan`] when a credential's span is empty, ends past the text or
/// has an end inside a character. Nothing is overwritten then: a span that
/// cannot be trusted is a span that may have missed the value.
pub fn mask_credentials(text: &str, found: &[Found]) -> Result<Option<String>, InvalidSpan> {
    let mut bytes: Option<Vec<u8>> = None;
    for f in found.iter().filter(|f| f.kind.class() == Class::Secret) {
        if f.start >= f.end
            || f.end > text.len()
            || !text.is_char_boundary(f.start)
            || !text.is_char_boundary(f.end)
        {
            return Err(InvalidSpan);
        }
        bytes
            .get_or_insert_with(|| text.as_bytes().to_vec())
            .get_mut(f.start..f.end)
            .ok_or(InvalidSpan)?
            .fill(b'*');
    }
    // Whole characters were overwritten by ASCII, so this is text. If it is
    // not, a span was wrong in a way the checks above missed, and the text
    // is refused like any other whose spans cannot be trusted.
    bytes
        .map(String::from_utf8)
        .transpose()
        .map_err(|_| InvalidSpan)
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

/// A key that `taken` does not know: `base`, or `base#2`, `base#3`, and so
/// on. Two keys that were different before a cut can be the same after it:
/// every email address used as a key becomes the same placeholder.
///
/// `next` remembers, for each base that has needed a number, the number to
/// try next. Without it each new member of an object whose keys all become
/// one placeholder would count up from 2 again, and a message of a megabyte
/// whose keys are all email addresses would cost this walk minutes (the work
/// grows with the square of the number of keys). With it each key costs a
/// lookup or two. The answer is the same: a number that was tried and taken
/// stays taken, because the members of an object are only ever added.
fn unique_key(
    taken: &dyn Fn(&str) -> bool,
    next: &mut HashMap<String, usize>,
    base: String,
) -> String {
    if !taken(&base) {
        return base;
    }
    let mut n = next.get(&base).copied().unwrap_or(2usize);
    let found = loop {
        let candidate = format!("{base}#{n}");
        n = n.saturating_add(1);
        if !taken(&candidate) {
            break candidate;
        }
    };
    next.insert(base, n);
    found
}

/// What a callback is given besides the text: the name of the member the
/// text is the value of, if it is one (or an item of the array that is), for
/// a rule that reads `name = value` across two strings.
type Visit<'a> = dyn FnMut(LeafKind, Option<&str>, &str) -> Option<String> + 'a;

/// The words that name the member of an object that holds the name of a
/// setting in the member beside it: `{"name": "DB_PASSWORD", "value": "..."}`.
const NAME_MEMBERS: [&str; 5] = ["name", "key", "variable", "var", "field"];
/// The members that hold the value of a setting named in one of those.
const VALUE_MEMBERS: [&str; 2] = ["value", "val"];

/// The name that goes with the value of `key` in `map`: the key, or when the
/// key is `value` and a member beside it is a name, that name.
fn name_of<'a>(map: &'a Map<String, Value>, key: &'a str) -> &'a str {
    if VALUE_MEMBERS.iter().any(|v| key.eq_ignore_ascii_case(v)) {
        for (sibling, member) in map {
            if NAME_MEMBERS.iter().any(|n| sibling.eq_ignore_ascii_case(n))
                && let Value::String(name) = member
            {
                return name;
            }
        }
    }
    key
}

fn walk(
    value: &Value,
    depth: usize,
    name: Option<&str>,
    state: &mut State<'_>,
    f: &mut Visit<'_>,
) -> Result<Value, WalkError> {
    state.node()?;
    match value {
        Value::Null | Value::Bool(_) => Ok(value.clone()),
        Value::Number(n) => {
            let text = n.to_string();
            state.charge(text.len())?;
            Ok(match f(LeafKind::Number, name, &text) {
                Some(replacement) => Value::String(replacement),
                None => value.clone(),
            })
        }
        Value::String(s) => {
            state.charge(s.len())?;
            Ok(match f(LeafKind::Text, name, s) {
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
                out.push(walk(item, depth.saturating_add(1), name, state, f)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            if depth >= state.limits.max_depth() {
                return Err(WalkError::Depth);
            }
            let mut out = Map::new();
            let mut next_number: HashMap<String, usize> = HashMap::new();
            for (key, member) in map {
                state.node()?;
                state.charge(key.len())?;
                let new_key = f(LeafKind::Key, None, key).unwrap_or_else(|| key.clone());
                let member_name = Some(name_of(map, key));
                let new_member = walk(member, depth.saturating_add(1), member_name, state, f)?;
                let new_key = unique_key(&|k| out.contains_key(k), &mut next_number, new_key);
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
    f: &mut Visit<'_>,
) -> Result<Value, WalkError> {
    let mut state = State {
        limits,
        nodes: 0,
        bytes: 0,
    };
    walk(value, 0, None, &mut state, f)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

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

    // ---- What a service other than this crate is shown

    #[test]
    fn a_credential_is_overwritten_by_as_many_stars_as_it_had_bytes() {
        let text = "pass hunter2-value and more";
        let masked = mask_credentials(text, &[f(Kind::CloudAccessKey, 5, 18)])
            .unwrap()
            .unwrap();
        assert_eq!(masked, "pass ************* and more");
        assert_eq!(masked.len(), text.len());
    }

    #[test]
    fn what_is_left_of_the_text_is_where_it_was_whatever_the_characters_are() {
        // `é` is two bytes. The credential holds two of them; the text before
        // and after holds one each. Offsets after the credential must not move.
        let text = "é=sécrétX-é!";
        let start = text.find('=').unwrap() + 1;
        let end = text.find('!').unwrap() - "é".len();
        let masked = mask_credentials(text, &[f(Kind::PrivateKey, start, end)])
            .unwrap()
            .unwrap();
        assert_eq!(masked.len(), text.len());
        assert!(masked.starts_with("é="));
        assert!(masked.ends_with("é!"));
        assert_eq!(masked.matches('*').count(), end - start);
        assert_eq!(masked.get(end..), text.get(end..));
    }

    #[test]
    fn text_without_a_credential_is_not_copied() {
        assert_eq!(mask_credentials("plain", &[]), Ok(None));
        // Personal data is what a service that looks for names is there to read.
        assert_eq!(
            mask_credentials("mail a@b.co now", &[f(Kind::Email, 5, 11)]),
            Ok(None)
        );
    }

    #[test]
    fn personal_data_beside_a_credential_is_left_as_it_is() {
        let text = "a@b.co then hunter2-value";
        let masked = mask_credentials(
            text,
            &[f(Kind::Email, 0, 6), f(Kind::CloudAccessKey, 12, 25)],
        )
        .unwrap()
        .unwrap();
        assert_eq!(masked, "a@b.co then *************");
    }

    #[test]
    fn credentials_that_overlap_or_touch_are_all_overwritten() {
        let text = "0123456789";
        let masked = mask_credentials(
            text,
            &[
                f(Kind::CloudAccessKey, 2, 6),
                f(Kind::PrivateKey, 4, 8),
                f(Kind::CloudAccessKey, 8, 9),
            ],
        )
        .unwrap()
        .unwrap();
        assert_eq!(masked, "01*******9");
    }

    #[test]
    fn a_credential_span_that_cannot_be_trusted_overwrites_nothing() {
        let text = "aé=secret";
        for bad in [
            f(Kind::CloudAccessKey, 4, 4),
            f(Kind::CloudAccessKey, 5, 4),
            f(Kind::CloudAccessKey, 3, 40),
            // Starts, or ends, inside the two bytes of `é`.
            f(Kind::CloudAccessKey, 2, 8),
            f(Kind::CloudAccessKey, 1, 2),
        ] {
            assert_eq!(mask_credentials(text, &[bad]), Err(InvalidSpan), "{bad:?}");
        }
        // A bad span of personal data is not looked at: it is not masked.
        assert_eq!(mask_credentials(text, &[f(Kind::Email, 2, 40)]), Ok(None));
    }

    // ---- JSON

    fn collect(value: &Value, limits: &Limits) -> Result<Vec<(LeafKind, String)>, WalkError> {
        let mut seen = Vec::new();
        transform(value, limits, &mut |kind, _, text| {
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
        let copy = transform(&value, &Limits::DEFAULT, &mut |_, _, _| None).unwrap();
        assert_eq!(copy, value);
    }

    #[test]
    fn a_replaced_text_replaces_the_string_key_or_number_it_came_from() {
        let value = json!({"k@e.co": ["s@e.co", 12345], "n": 1});
        let out = transform(&value, &Limits::DEFAULT, &mut |kind, _, text| {
            (text.contains('@') || (kind == LeafKind::Number && text == "12345"))
                .then(|| "X".to_owned())
        })
        .unwrap();
        assert_eq!(out, json!({"X": ["X", "X"], "n": 1}));
    }

    #[test]
    fn two_keys_that_become_the_same_stay_two_members() {
        let value = json!({"a@e.co": 1, "b@e.co": 2, "c@e.co": 3});
        let out = transform(&value, &Limits::DEFAULT, &mut |kind, _, _| {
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

    /// What `unique_key` did before it remembered where it had got to: count
    /// up from 2 each time. The reference the quick one is held to.
    fn counting_up_from_two(taken: &HashSet<String>, base: &str) -> String {
        if !taken.contains(base) {
            return base.to_owned();
        }
        let mut n = 2usize;
        loop {
            let candidate = format!("{base}#{n}");
            if !taken.contains(&candidate) {
                return candidate;
            }
            n = n.saturating_add(1);
        }
    }

    #[test]
    fn the_numbers_given_to_keys_that_become_one_are_those_of_counting_up_from_two() {
        // Bases that meet each other and meet the numbered keys that earlier
        // bases made: `a` makes `a#2` and `a#3`, which two of the others
        // are, and `a#2` makes `a#2#2`.
        const BASES: [&str; 7] = ["a", "a#2", "a#3", "b", "a#2#2", "a#", "a"];
        for rotation in 0..BASES.len() {
            let mut order = BASES;
            order.rotate_left(rotation);
            let mut taken: HashSet<String> = HashSet::new();
            let mut reference: HashSet<String> = HashSet::new();
            let mut next = HashMap::new();
            for base in order.iter().cycle().take(500) {
                let quick = unique_key(&|k| taken.contains(k), &mut next, (*base).to_owned());
                let slow = counting_up_from_two(&reference, base);
                assert_eq!(quick, slow, "rotation {rotation}");
                assert!(taken.insert(quick), "a key was given out twice");
                reference.insert(slow);
            }
        }
    }

    #[test]
    fn keys_that_become_one_cost_a_few_lookups_each_and_not_one_for_every_key_before_them() {
        const KEYS: usize = 4_000;
        let looked_at = std::cell::Cell::new(0usize);
        let mut taken: HashSet<String> = HashSet::new();
        let mut next = HashMap::new();
        for _ in 0..KEYS {
            let key = unique_key(
                &|k| {
                    looked_at.set(looked_at.get().saturating_add(1));
                    taken.contains(k)
                },
                &mut next,
                "[redacted:email]".to_owned(),
            );
            assert!(taken.insert(key), "a key was given out twice");
        }
        assert_eq!(taken.len(), KEYS);
        // A look at the base and a look at the number: two a key. Counting up
        // from 2 each time takes some eight million.
        assert!(
            looked_at.get() <= KEYS.saturating_mul(3),
            "{} lookups for {KEYS} keys",
            looked_at.get()
        );
    }

    #[test]
    fn numbers_taken_by_other_keys_are_skipped_once_and_not_again_for_every_key() {
        // A message can bring the numbered keys itself, to make the walk step
        // over them: `[redacted:email]#2` to `[redacted:email]#2001`.
        const BROUGHT: usize = 2_000;
        const KEYS: usize = 2_000;
        let base = "[redacted:email]";
        let looked_at = std::cell::Cell::new(0usize);
        let mut taken: HashSet<String> = (2..BROUGHT.saturating_add(2))
            .map(|n| format!("{base}#{n}"))
            .collect();
        taken.insert(base.to_owned());
        let mut next = HashMap::new();
        for _ in 0..KEYS {
            let key = unique_key(
                &|k| {
                    looked_at.set(looked_at.get().saturating_add(1));
                    taken.contains(k)
                },
                &mut next,
                base.to_owned(),
            );
            assert!(taken.insert(key), "a key was given out twice");
        }
        let bound = BROUGHT.saturating_add(KEYS).saturating_mul(3);
        assert!(
            looked_at.get() <= bound,
            "{} lookups for {KEYS} keys",
            looked_at.get()
        );
    }

    #[test]
    fn a_key_that_becomes_another_key_that_is_there_stays_a_member() {
        let value = json!({"X": 1, "a@e.co": 2});
        let out = transform(&value, &Limits::DEFAULT, &mut |kind, _, text| {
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
