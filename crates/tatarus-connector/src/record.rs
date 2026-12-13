//! The records the connector reads and annotates.
//!
//! Every identifier and text here is bounded and checked at the trust
//! boundary: the tool arguments come from the model, through the gateway,
//! and the backend's answers come over a socket. Nothing is trusted for its
//! shape.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The longest record identifier.
pub const MAX_RECORD_ID_BYTES: usize = 64;
/// The longest note.
pub const MAX_NOTE_BYTES: usize = 4 * 1024;
/// The longest idempotency key.
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;
/// The longest record body.
pub const MAX_RECORD_BODY_BYTES: usize = 8 * 1024;
/// The most notes a record holds. With the bounds above, a record full of
/// text that JSON escapes to twice its length still serialises inside the
/// 64 KiB either side of the backend socket reads, so a record that accepted
/// every write stays readable (the test
/// `a_full_record_fits_the_socket_read_limit` pins the arithmetic).
pub const MAX_NOTES_PER_RECORD: usize = 4;

/// Why a value does not make a record identifier, note or key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    /// A running durable store cannot be reseeded.
    #[error("the durable store is already initialized")]
    AlreadyInitialized,
    /// Empty.
    #[error("empty")]
    Empty,
    /// Over the limit.
    #[error("over the size limit")]
    TooLong,
    /// More notes than a record holds.
    #[error("more notes than a record holds")]
    TooManyNotes,
    /// A seed note identifier leaves no following identifier available.
    #[error("the note identifier space is exhausted")]
    NoteIdExhausted,
    /// A character outside the allowed set.
    #[error("a character outside the allowed set")]
    Character,
}

fn check_token(text: &str, max: usize) -> Result<(), RecordError> {
    if text.is_empty() {
        return Err(RecordError::Empty);
    }
    if text.len() > max {
        return Err(RecordError::TooLong);
    }
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(RecordError::Character);
    }
    Ok(())
}

/// The identifier of a record: 1 to 64 ASCII letters, digits, `-`, `_` or `.`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct RecordId(String);

impl RecordId {
    /// Parses an identifier.
    ///
    /// # Errors
    /// [`RecordError`] when the text is empty, too long or has another
    /// character.
    pub fn parse(text: &str) -> Result<Self, RecordError> {
        check_token(text, MAX_RECORD_ID_BYTES)?;
        Ok(Self(text.to_owned()))
    }

    /// The identifier as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RecordId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RecordId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The caller's idempotency key for a write: 1 to 128 ASCII letters, digits,
/// `-`, `_` or `.`. Two writes with one key on one record are one write.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// Parses a key.
    ///
    /// # Errors
    /// [`RecordError`] when the text is empty, too long or has another
    /// character.
    pub fn parse(text: &str) -> Result<Self, RecordError> {
        check_token(text, MAX_IDEMPOTENCY_KEY_BYTES)?;
        Ok(Self(text.to_owned()))
    }

    /// The key as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for IdempotencyKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The text of a note: 1 to 4096 bytes of UTF-8 without control characters
/// other than newline and tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct NoteText(String);

impl NoteText {
    /// Parses a note.
    ///
    /// # Errors
    /// [`RecordError`] when the text is empty, too long or has a control
    /// character.
    pub fn parse(text: &str) -> Result<Self, RecordError> {
        if text.is_empty() {
            return Err(RecordError::Empty);
        }
        if text.len() > MAX_NOTE_BYTES {
            return Err(RecordError::TooLong);
        }
        if text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
        {
            return Err(RecordError::Character);
        }
        Ok(Self(text.to_owned()))
    }

    /// The note as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for NoteText {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The identifier of a note on a record, assigned by the backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NoteId(pub u64);

/// A note on a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Note {
    /// The note's identifier.
    pub id: NoteId,
    /// The text.
    pub text: NoteText,
    /// The key the write was made under.
    pub key: IdempotencyKey,
}

/// A record: the thing the internal read returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// The identifier.
    pub id: RecordId,
    /// The record's own text.
    pub body: String,
    /// The notes on it, oldest first. A retracted note is absent.
    pub notes: Vec<Note>,
}

impl Record {
    /// The approved resource version, covering the identifier, body and
    /// visible notes in order in the canonical JSON of the record.
    ///
    /// # Errors
    /// A note identifier beyond the exact JSON integer range cannot be
    /// represented in a signed preview.
    pub fn preview_digest(&self) -> Result<tatarus_core::Sha256Digest, tatarus_canon::EncodeError> {
        tatarus_canon::canonical_bytes_of(self).map(|bytes| tatarus_crypto::sha256(&bytes))
    }

    /// Checks the body and note counts and the encoded response size against
    /// the backend socket's read bound. Control characters in the body may
    /// expand sixfold in JSON.
    /// The notes' own texts and keys were bounded when they were parsed.
    ///
    /// # Errors
    /// [`RecordError::TooLong`] or [`RecordError::TooManyNotes`].
    pub fn check_bounds(&self) -> Result<(), RecordError> {
        if self.body.len() > MAX_RECORD_BODY_BYTES {
            return Err(RecordError::TooLong);
        }
        if self.notes.len() > MAX_NOTES_PER_RECORD {
            return Err(RecordError::TooManyNotes);
        }
        let wire = serde_json::to_vec(self).map_err(|_| RecordError::TooLong)?;
        if wire.len() > crate::uds::MAX_BODY_BYTES {
            return Err(RecordError::TooLong);
        }
        Ok(())
    }
}

/// What a write returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Annotation {
    /// The record written.
    pub record: RecordId,
    /// The note written, or the one the key already named.
    pub note: NoteId,
    /// Whether the key had been used before with the same text, so that
    /// nothing was written this time.
    pub replayed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every bound at its limit, with text that JSON escapes to twice its
    /// length: the serialised record must fit what the socket client reads,
    /// or a record that accepted every write becomes unreadable.
    #[test]
    fn a_full_record_fits_the_socket_read_limit() {
        let escaped_note = "\"".repeat(MAX_NOTE_BYTES);
        let record = Record {
            id: RecordId::parse(&"r".repeat(MAX_RECORD_ID_BYTES)).unwrap_or_else(|e| panic!("{e}")),
            body: "\"".repeat(MAX_RECORD_BODY_BYTES),
            notes: (0..MAX_NOTES_PER_RECORD)
                .map(|n| Note {
                    id: NoteId(u64::MAX.saturating_sub(n as u64)),
                    text: NoteText::parse(&escaped_note).unwrap_or_else(|e| panic!("{e}")),
                    key: IdempotencyKey::parse(&"k".repeat(MAX_IDEMPOTENCY_KEY_BYTES))
                        .unwrap_or_else(|e| panic!("{e}")),
                })
                .collect(),
        };
        assert_eq!(record.check_bounds(), Ok(()));
        let wire = serde_json::to_vec(&record).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            wire.len() <= crate::uds::MAX_BODY_BYTES,
            "{} bytes exceed the {} byte read limit",
            wire.len(),
            crate::uds::MAX_BODY_BYTES
        );
        let mut over = record.clone();
        over.notes.push(over.notes[0].clone());
        assert_eq!(over.check_bounds(), Err(RecordError::TooManyNotes));
        let mut long = record;
        long.body.push('x');
        assert_eq!(long.check_bounds(), Err(RecordError::TooLong));
    }

    #[test]
    fn a_record_with_sixfold_json_expansion_is_refused_if_it_exceeds_the_wire_limit() {
        let record = Record {
            id: RecordId::parse("control-heavy").unwrap_or_else(|e| panic!("{e}")),
            body: "\0".repeat(MAX_RECORD_BODY_BYTES),
            notes: (0..MAX_NOTES_PER_RECORD)
                .map(|n| Note {
                    id: NoteId(n as u64),
                    text: NoteText::parse(&"\t".repeat(MAX_NOTE_BYTES))
                        .unwrap_or_else(|e| panic!("{e}")),
                    key: IdempotencyKey::parse(&format!("key-{n}"))
                        .unwrap_or_else(|e| panic!("{e}")),
                })
                .collect(),
        };
        let wire = serde_json::to_vec(&record).unwrap_or_else(|e| panic!("{e}"));
        assert!(wire.len() > crate::uds::MAX_BODY_BYTES);
        assert_eq!(record.check_bounds(), Err(RecordError::TooLong));
    }

    #[test]
    fn identifiers_are_bounded_and_ascii() {
        assert!(RecordId::parse("inv-2026.001_a").is_ok());
        assert_eq!(RecordId::parse(""), Err(RecordError::Empty));
        assert_eq!(
            RecordId::parse(&"a".repeat(MAX_RECORD_ID_BYTES + 1)),
            Err(RecordError::TooLong)
        );
        assert_eq!(RecordId::parse("a b"), Err(RecordError::Character));
        assert_eq!(RecordId::parse("a/b"), Err(RecordError::Character));
        assert_eq!(IdempotencyKey::parse("é"), Err(RecordError::Character));
    }

    #[test]
    fn notes_refuse_control_characters_but_keep_newlines() {
        assert!(NoteText::parse("line one\n\tindented").is_ok());
        assert_eq!(NoteText::parse("a\u{7}b"), Err(RecordError::Character));
        assert_eq!(NoteText::parse("a\u{1b}[31m"), Err(RecordError::Character));
        assert_eq!(
            NoteText::parse(&"x".repeat(MAX_NOTE_BYTES + 1)),
            Err(RecordError::TooLong)
        );
    }

    #[test]
    fn deserialising_applies_the_same_checks() {
        assert!(serde_json::from_str::<RecordId>("\"ok-1\"").is_ok());
        assert!(serde_json::from_str::<RecordId>("\"not ok\"").is_err());
        assert!(serde_json::from_str::<NoteText>("\"\"").is_err());
        assert!(
            serde_json::from_str::<Record>(r#"{"id":"r","body":"","notes":[],"x":1}"#).is_err()
        );
    }
}
