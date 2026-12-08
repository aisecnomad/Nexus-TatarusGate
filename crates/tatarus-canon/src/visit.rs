//! Building a [`Value`] from the events of a `serde` deserializer.
//!
//! The deserializer is the tokenizer: it decides where each token is and what
//! it denotes. Everything a tokenizer leaves open is decided here, and
//! decided once: duplicate names, nesting depth, the number of values, and
//! which numbers are acceptable.

use std::cell::Cell;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error as DeError, MapAccess, SeqAccess, Visitor};

use crate::number::Number;
use crate::object::Object;
use crate::spelling::{is_plain_integer, same_value};
use crate::track::last_number_token;
use crate::value::Value;

/// 2^53. Below this magnitude an integral double is a safe integer, so the
/// spelling of a number can no longer change how it is treated.
const TWO_POW_53: f64 = 9_007_199_254_740_992.0;

/// 10^21. A number of 2^53 or more in magnitude and below this is refused
/// whatever its spelling (V9, `Range`). The canonical form of such a number
/// is plain digits, and the ledger reports that the Nexus-Symbiote reader
/// refuses plain digits from 2^53 up (not checked against its code here).
/// Refusing the whole band here means that no document this crate accepts
/// depends on how a reader treats those digits, and that the canonical
/// output of an accepted document reads back unchanged.
const TEN_POW_21: f64 = 1e21;

/// The longest spelling, in characters, that a number of 2^53 or more in
/// magnitude may have. The canonical spelling of such a double has at most 24
/// characters, so a longer literal that still means the same is padded (a
/// mantissa with dozens of zeros, say), which no sender needs. Refusing it
/// bounds the work done per number, and it is what the Go implementation of
/// the same rule does, so that both refuse the same documents.
const MAX_LARGE_SPELLING: usize = 64;

/// The longest spelling, in bytes/characters, that any JSON number token may
/// have (`TG-AUD-050`), matching the Python and Go JCS contract oracles.
pub(crate) const MAX_NUMBER_SPELLING: usize = 4096;

/// The member name under which `serde_json` hands a number to a visitor when
/// its `arbitrary_precision` feature is on.
///
/// Cargo unifies features across the whole build, so a dependency of some
/// other crate in the gateway can switch that feature on without any change
/// here. The tokenizer then reports every number that is not a small integer
/// as a one-member object with this name, holding the digits as a string.
/// Left alone, this visitor would store that object as the value: `1e400`
/// would be "accepted" as a string, and every number rule in
/// [`parse`](crate::parse) would be skipped. Refusing the name turns that silent
/// corruption into a refusal of every such number. The cost is that a
/// document which really uses this name as a member is refused too, which
/// no legitimate document does.
const RESERVED_NUMBER_NAME: &str = "$serde_json::private::Number";

/// Where the events come from, which decides how numbers are judged.
#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    /// `serde_json` reading text through its string reader. It cannot say
    /// how a number was spelled.
    Text,
    /// `serde_json` reading text through a
    /// [`TrackedReader`](crate::track::TrackedReader) that counts into
    /// `consumed`.
    TrackedText {
        /// The whole document.
        input: &'a str,
        /// How many bytes of it the tokenizer has taken.
        consumed: &'a Cell<usize>,
    },
    /// Some other deserializer, handing over values that already have a
    /// type. There is no spelling to consult.
    Typed,
}

/// Why the visitor stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// Arrays and objects nested deeper than allowed.
    TooDeep,
    /// More values than allowed.
    TooManyNodes,
    /// Two members of one object with the same name.
    DuplicateKey,
    /// A number that is not acceptable.
    NumberOutOfRange,
    /// A number whose spelling decides, read from a source that cannot show
    /// the spelling. The document must be read again through one that can.
    NeedsTokenText,
    /// The text found for a number is not what the tokenizer reported.
    TokenMismatch,
    /// A member has the name `serde_json` uses internally to hand over a
    /// number. See [`RESERVED_NUMBER_NAME`].
    ReservedName,
}

impl Failure {
    /// The text handed to the deserializer's error type. It never contains
    /// anything from the document.
    const fn message(self) -> &'static str {
        match self {
            Self::TooDeep => "arrays and objects are nested too deeply",
            Self::TooManyNodes => "the document has too many values",
            Self::DuplicateKey => "an object has two members with the same name",
            Self::NumberOutOfRange => "a number is outside the range that can be read without loss",
            Self::NeedsTokenText => "a number needs to be read again with its spelling",
            Self::TokenMismatch => "the spelling of a number could not be established",
            Self::ReservedName => "a member has a name that is reserved for the tokenizer",
        }
    }
}

/// What the tokenizer reported for a number of 2^53 or more in magnitude.
#[derive(Clone, Copy)]
enum Reported {
    Unsigned(u64),
    Signed(i64),
    Double(f64),
}

/// The state shared by every visitor of one document.
pub(crate) struct Session<'a> {
    max_depth: usize,
    max_nodes: usize,
    nodes: Cell<usize>,
    failure: Cell<Option<Failure>>,
    source: Source<'a>,
}

impl<'a> Session<'a> {
    /// A session with the given limits.
    pub(crate) const fn new(max_depth: usize, max_nodes: usize, source: Source<'a>) -> Self {
        Self {
            max_depth,
            max_nodes,
            nodes: Cell::new(0),
            failure: Cell::new(None),
            source,
        }
    }

    /// The first failure the visitors reported, if any.
    ///
    /// The deserializer's own error type carries only text. Keeping the
    /// failure here lets the caller tell the cases apart without reading that
    /// text.
    pub(crate) const fn failure(&self) -> Option<Failure> {
        self.failure.get()
    }

    /// Records a failure and returns the error that stops the deserializer.
    fn fail<E: DeError>(&self, failure: Failure) -> E {
        if self.failure.get().is_none() {
            self.failure.set(Some(failure));
        }
        E::custom(failure.message())
    }

    /// Counts one value against the limit.
    fn count_node<E: DeError>(&self) -> Result<(), E> {
        match self.nodes.get().checked_add(1) {
            Some(count) if count <= self.max_nodes => {
                self.nodes.set(count);
                Ok(())
            }
            Some(_) | None => Err(self.fail(Failure::TooManyNodes)),
        }
    }

    /// The depth of a container directly inside `depth` containers.
    fn enter<E: DeError>(&self, depth: usize) -> Result<usize, E> {
        match depth.checked_add(1) {
            Some(inner) if inner <= self.max_depth => Ok(inner),
            Some(_) | None => Err(self.fail(Failure::TooDeep)),
        }
    }

    /// Enforces [`MAX_NUMBER_SPELLING`] across all JSON numbers when reading
    /// from [`Source::TrackedText`].
    fn check_tracked_number_len<E: DeError>(&self) -> Result<(), E> {
        if let Source::TrackedText { input, consumed } = self.source
            && consumed.get() > MAX_NUMBER_SPELLING
        {
            let Some(token) = last_number_token(input, consumed.get()) else {
                return Err(self.fail(Failure::TokenMismatch));
            };
            if token.len() > MAX_NUMBER_SPELLING {
                return Err(self.fail(Failure::NumberOutOfRange));
            }
        }
        Ok(())
    }

    /// A number the tokenizer reported as an unsigned integer. It has no
    /// fraction and no exponent, and JSON allows neither a leading zero nor
    /// a plus sign, so the digits of `n` are the spelling.
    fn number_from_u64<E: DeError>(&self, n: u64) -> Result<Number, E> {
        self.check_tracked_number_len()?;
        match Number::from_u64(n) {
            Ok(number) => Ok(number),
            Err(_) => self.large(Reported::Unsigned(n)),
        }
    }

    /// As [`Session::number_from_u64`], for a negative number.
    fn number_from_i64<E: DeError>(&self, n: i64) -> Result<Number, E> {
        self.check_tracked_number_len()?;
        match Number::from_i64(n) {
            Ok(number) => Ok(number),
            Err(_) => self.large(Reported::Signed(n)),
        }
    }

    fn number_from_f64<E: DeError>(&self, x: f64) -> Result<Number, E> {
        self.check_tracked_number_len()?;
        // Written so that NaN takes the careful path, although a tokenizer
        // reading JSON text never reports one.
        if x.abs() < TWO_POW_53 {
            return self.finite(x);
        }
        self.large(Reported::Double(x))
    }

    /// A number of 2^53 or more in magnitude, which a double holds only
    /// approximately. It is accepted when what the sender wrote means exactly
    /// what the canonical form will say, and when it is written as plain
    /// digits, is that form (rule R in [`parse`](crate::parse)).
    fn large<E: DeError>(&self, reported: Reported) -> Result<Number, E> {
        let (input, consumed) = match self.source {
            Source::Text => return Err(self.fail(Failure::NeedsTokenText)),
            Source::TrackedText { input, consumed } => (input, consumed),
            // There is no spelling to consult. An integer type promises an
            // exact value for every number of its type, which a double
            // cannot keep; a double type promises a double.
            Source::Typed => {
                return match reported {
                    Reported::Double(x) => self.finite(x),
                    Reported::Unsigned(_) | Reported::Signed(_) => {
                        Err(self.fail(Failure::NumberOutOfRange))
                    }
                };
            }
        };
        let Some(token) = last_number_token(input, consumed.get()) else {
            return Err(self.fail(Failure::TokenMismatch));
        };
        if token.len() > MAX_LARGE_SPELLING {
            return Err(self.fail(Failure::NumberOutOfRange));
        }
        // The text is trusted only if the tokenizer itself reads it as the
        // very number it has just reported.
        let as_double = serde_json::from_str::<f64>(token).ok();
        let confirmed = match reported {
            Reported::Unsigned(n) => token.parse::<u64>() == Ok(n),
            Reported::Signed(n) => token.parse::<i64>() == Ok(n),
            Reported::Double(x) => as_double.is_some_and(|again| again.to_bits() == x.to_bits()),
        };
        let Some(x) = as_double.filter(|_| confirmed) else {
            return Err(self.fail(Failure::TokenMismatch));
        };
        if x.abs() < TEN_POW_21 {
            return Err(self.fail(Failure::NumberOutOfRange));
        }
        let number = self.finite(x)?;
        let mut buffer = ryu_js::Buffer::new();
        let canonical = number.canonical_text(&mut buffer);
        let means_what_it_says = if is_plain_integer(token) {
            // Plain digits: a reader that keeps integers exact prints the
            // digits it read, and a reader of doubles prints the canonical
            // form. They agree only if the two are one text.
            token == canonical
        } else {
            same_value(token, canonical)
        };
        if means_what_it_says {
            Ok(number)
        } else {
            Err(self.fail(Failure::NumberOutOfRange))
        }
    }

    fn finite<E: DeError>(&self, x: f64) -> Result<Number, E> {
        Number::from_f64(x).map_err(|_| self.fail(Failure::NumberOutOfRange))
    }
}

/// Reads one value. It is the seed handed to the deserializer and the
/// visitor the deserializer calls back.
#[derive(Clone, Copy)]
pub(crate) struct ValueSeed<'s, 'a> {
    session: &'s Session<'a>,
    /// How many arrays and objects enclose the value.
    depth: usize,
}

impl<'s, 'a> ValueSeed<'s, 'a> {
    /// The seed for the value at the top of a document.
    pub(crate) const fn root(session: &'s Session<'a>) -> Self {
        Self { session, depth: 0 }
    }
}

impl<'de> DeserializeSeed<'de> for ValueSeed<'_, '_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ValueSeed<'_, '_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: DeError>(self, b: bool) -> Result<Value, E> {
        self.session.count_node()?;
        Ok(Value::Bool(b))
    }

    fn visit_i64<E: DeError>(self, n: i64) -> Result<Value, E> {
        self.session.count_node()?;
        self.session.number_from_i64(n).map(Value::Number)
    }

    fn visit_u64<E: DeError>(self, n: u64) -> Result<Value, E> {
        self.session.count_node()?;
        self.session.number_from_u64(n).map(Value::Number)
    }

    fn visit_f64<E: DeError>(self, x: f64) -> Result<Value, E> {
        self.session.count_node()?;
        self.session.number_from_f64(x).map(Value::Number)
    }

    fn visit_str<E: DeError>(self, s: &str) -> Result<Value, E> {
        self.session.count_node()?;
        Ok(Value::String(s.to_owned()))
    }

    fn visit_string<E: DeError>(self, s: String) -> Result<Value, E> {
        self.session.count_node()?;
        Ok(Value::String(s))
    }

    fn visit_unit<E: DeError>(self) -> Result<Value, E> {
        self.session.count_node()?;
        Ok(Value::Null)
    }

    // `Option` reaches a visitor only from a typed source: an absent value
    // is null, and a present one is the value itself.
    fn visit_none<E: DeError>(self) -> Result<Value, E> {
        self.visit_unit()
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        self.session.count_node()?;
        let element = Self {
            session: self.session,
            depth: self.session.enter(self.depth)?,
        };
        // No capacity is reserved from the size hint: a typed source could
        // claim any size. The vector grows with the elements that arrive,
        // and each of those has been counted against the limit.
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(element)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        self.session.count_node()?;
        let member = Self {
            session: self.session,
            depth: self.session.enter(self.depth)?,
        };
        let mut object = Object::new();
        while let Some(name) = map.next_key_seed(NameSeed {
            session: self.session,
        })? {
            // The name is checked before its value is read, so a duplicate
            // costs nothing beyond the name.
            let Ok(slot) = object.slot(name) else {
                return Err(self.session.fail(Failure::DuplicateKey));
            };
            slot.fill(map.next_value_seed(member)?);
        }
        Ok(Value::Object(object))
    }
}

/// Reads one member name. The tokenizer has already unescaped it, so two
/// spellings of one name arrive here as the same string.
struct NameSeed<'s, 'a> {
    session: &'s Session<'a>,
}

impl<'de> DeserializeSeed<'de> for NameSeed<'_, '_> {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for NameSeed<'_, '_> {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a string as a member name")
    }

    // A member counts as a value in its own right, on top of the value it
    // holds, so an object with many small members cannot stay under the limit
    // while costing a map entry each.
    fn visit_str<E: DeError>(self, s: &str) -> Result<String, E> {
        self.session.count_node()?;
        if s == RESERVED_NUMBER_NAME {
            return Err(self.session.fail(Failure::ReservedName));
        }
        Ok(s.to_owned())
    }

    fn visit_string<E: DeError>(self, s: String) -> Result<String, E> {
        self.session.count_node()?;
        if s == RESERVED_NUMBER_NAME {
            return Err(self.session.fail(Failure::ReservedName));
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use serde::de::IntoDeserializer as _;
    use serde::de::value::{Error as ValueError, MapDeserializer, SeqDeserializer};

    use super::*;

    fn typed() -> Session<'static> {
        Session::new(4, 16, Source::Typed)
    }

    fn read<'de, D: Deserializer<'de>>(
        session: &Session<'_>,
        deserializer: D,
    ) -> Result<Value, D::Error> {
        ValueSeed::root(session).deserialize(deserializer)
    }

    #[test]
    fn a_typed_integer_must_be_within_the_safe_range() {
        let session = typed();
        let value = read(&session, 9_007_199_254_740_991_u64.into_deserializer());
        assert_eq!(
            value,
            Ok::<_, ValueError>(Value::Number(
                Number::from_u64(9_007_199_254_740_991).unwrap()
            ))
        );

        // 2^53 is exact as a double, but a typed integer promises exactness
        // for its whole type, and a double cannot keep that promise.
        for n in [9_007_199_254_740_992_u64, u64::MAX] {
            let session = typed();
            assert!(
                read::<serde::de::value::U64Deserializer<ValueError>>(
                    &session,
                    n.into_deserializer()
                )
                .is_err()
            );
            assert_eq!(session.failure(), Some(Failure::NumberOutOfRange));
        }
        for n in [-9_007_199_254_740_992_i64, i64::MIN] {
            let session = typed();
            assert!(
                read::<serde::de::value::I64Deserializer<ValueError>>(
                    &session,
                    n.into_deserializer()
                )
                .is_err()
            );
            assert_eq!(session.failure(), Some(Failure::NumberOutOfRange));
        }
    }

    #[test]
    fn a_typed_double_must_be_finite() {
        let session = typed();
        let value = read::<serde::de::value::F64Deserializer<ValueError>>(
            &session,
            1e300.into_deserializer(),
        );
        assert_eq!(value.unwrap().as_f64(), Some(1e300));
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let session = typed();
            assert!(
                read::<serde::de::value::F64Deserializer<ValueError>>(
                    &session,
                    x.into_deserializer()
                )
                .is_err()
            );
            assert_eq!(session.failure(), Some(Failure::NumberOutOfRange));
        }
    }

    #[test]
    fn text_without_positions_asks_for_a_second_reading_of_large_doubles() {
        let session = Session::new(4, 16, Source::Text);
        assert!(
            read::<serde::de::value::F64Deserializer<ValueError>>(
                &session,
                1e30.into_deserializer()
            )
            .is_err()
        );
        assert_eq!(session.failure(), Some(Failure::NeedsTokenText));
        // Below 2^53 the spelling cannot matter and no second reading is
        // needed.
        let session = Session::new(4, 16, Source::Text);
        let value = read::<serde::de::value::F64Deserializer<ValueError>>(
            &session,
            1.5.into_deserializer(),
        );
        assert_eq!(value.unwrap().as_f64(), Some(1.5));
        assert_eq!(session.failure(), None);
    }

    #[test]
    fn a_tracked_number_that_does_not_match_its_text_is_refused() {
        // The tokenizer "reports" 1e30 while the text at that place says
        // 2e30. That cannot happen with a real tokenizer. If it ever did,
        // the spelling rule would be judging the wrong text.
        let consumed = Cell::new(4);
        let session = Session::new(
            4,
            16,
            Source::TrackedText {
                input: "2e30",
                consumed: &consumed,
            },
        );
        assert!(
            read::<serde::de::value::F64Deserializer<ValueError>>(
                &session,
                1e30.into_deserializer()
            )
            .is_err()
        );
        assert_eq!(session.failure(), Some(Failure::TokenMismatch));

        // No number at that place at all.
        let consumed = Cell::new(2);
        let session = Session::new(
            4,
            16,
            Source::TrackedText {
                input: "[]",
                consumed: &consumed,
            },
        );
        assert!(
            read::<serde::de::value::F64Deserializer<ValueError>>(
                &session,
                1e30.into_deserializer()
            )
            .is_err()
        );
        assert_eq!(session.failure(), Some(Failure::TokenMismatch));
    }

    #[test]
    fn duplicate_names_from_a_typed_source_are_refused() {
        let session = typed();
        let pairs = vec![("a", 1u8), ("b", 2u8), ("a", 3u8)];
        let result = read(
            &session,
            MapDeserializer::<_, ValueError>::new(pairs.into_iter()),
        );
        assert!(result.is_err());
        assert_eq!(session.failure(), Some(Failure::DuplicateKey));
    }

    #[test]
    fn a_member_name_that_is_not_a_string_is_refused() {
        let session = typed();
        let pairs = vec![(1u8, 1u8)];
        let result = read(
            &session,
            MapDeserializer::<_, ValueError>::new(pairs.into_iter()),
        );
        assert!(result.is_err());
        // Refused by the name visitor's type, not by one of the limits.
        assert_eq!(session.failure(), None);
    }

    #[test]
    fn depth_and_node_limits_apply_to_typed_sources() {
        // Depth: [[1]] is two levels.
        let nested = vec![vec![1u8]];
        let session = Session::new(2, 16, Source::Typed);
        assert!(
            read(
                &session,
                SeqDeserializer::<_, ValueError>::new(nested.clone().into_iter())
            )
            .is_ok()
        );
        let session = Session::new(1, 16, Source::Typed);
        assert!(
            read(
                &session,
                SeqDeserializer::<_, ValueError>::new(nested.into_iter())
            )
            .is_err()
        );
        assert_eq!(session.failure(), Some(Failure::TooDeep));

        // Nodes: [1,2,3] is four values.
        let flat = vec![1u8, 2, 3];
        let session = Session::new(4, 4, Source::Typed);
        assert!(
            read(
                &session,
                SeqDeserializer::<_, ValueError>::new(flat.clone().into_iter())
            )
            .is_ok()
        );
        let session = Session::new(4, 3, Source::Typed);
        assert!(
            read(
                &session,
                SeqDeserializer::<_, ValueError>::new(flat.into_iter())
            )
            .is_err()
        );
        assert_eq!(session.failure(), Some(Failure::TooManyNodes));
    }

    #[test]
    fn only_the_first_failure_is_kept() {
        let session = typed();
        let _: ValueError = session.fail(Failure::DuplicateKey);
        let _: ValueError = session.fail(Failure::TooDeep);
        assert_eq!(session.failure(), Some(Failure::DuplicateKey));
    }

    #[test]
    fn failure_messages_are_fixed_text() {
        for failure in [
            Failure::TooDeep,
            Failure::TooManyNodes,
            Failure::DuplicateKey,
            Failure::NumberOutOfRange,
            Failure::NeedsTokenText,
            Failure::TokenMismatch,
            Failure::ReservedName,
        ] {
            assert!(failure.message().is_ascii());
            assert!(!failure.message().is_empty());
        }
    }
}
