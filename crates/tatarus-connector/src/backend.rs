//! The backend the connector fronts: one read, one reversible write.
//!
//! [`BackendPort`] is what the connector calls. [`MemoryBackend`] is the
//! Release 1a backend itself: records in memory, notes appended under an
//! idempotency key, and a journal from which the operator can retract any
//! note. It is served over a Unix socket by [`crate::uds::serve_backend`] and
//! reached through [`crate::uds::UdsBackend`]; tests use it directly.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use crate::record::{
    Annotation, IdempotencyKey, MAX_NOTES_PER_RECORD, Note, NoteId, NoteText, Record, RecordError,
    RecordId,
};

/// Why a backend call did not return what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BackendError {
    /// No record has the identifier.
    #[error("no such record")]
    NotFound,
    /// The idempotency key was used on this record with a different text.
    /// The earlier write stands; this one is not made.
    #[error("the idempotency key names a different write")]
    Conflict,
    /// The record holds as many notes as it may. Nothing is written until the
    /// operator retracts one.
    #[error("the record holds as many notes as it may")]
    Full,
    /// The backend refused the connector's own credential. A deployment
    /// fault, never the caller's.
    #[error("the backend refused the connector's credential")]
    Refused,
    /// The backend answered with something that is not its protocol.
    #[error("the backend's answer could not be read")]
    Malformed,
    /// The backend could not be reached, and nothing was sent.
    #[error("the backend is unavailable")]
    Unavailable,
    /// A write was sent and its fate is unknown. A retry under the same key
    /// is safe; a retry under another is a second write.
    #[error("the write was sent and its outcome is unknown")]
    OutcomeUnknown,
}

/// The future a backend call returns.
pub type BackendFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, BackendError>> + Send + 'a>>;

/// The two operations of the Release 1a backend.
///
/// Both take values the connector has already parsed and bounded. An
/// implementation never widens them: there is no list, no search and no
/// delete behind this port.
pub trait BackendPort: Send + Sync {
    /// The internal read.
    fn read(&self, id: &RecordId) -> BackendFuture<'_, Record>;

    /// The reversible write: appends `text` as a note on the record, once
    /// per `key`. A second call with the same key and text returns the first
    /// note with `replayed` set; the same key with another text is
    /// [`BackendError::Conflict`].
    fn annotate(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
    ) -> BackendFuture<'_, Annotation>;
}

/// One line of the backend's journal: what was written, and whether the
/// operator took it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    /// The record.
    pub record: RecordId,
    /// The note as written.
    pub note: Note,
    /// Whether [`MemoryBackend::retract`] removed it.
    pub retracted: bool,
}

/// The Release 1a backend: records in memory.
///
/// Reads and writes are serialised on one lock, which is the right size for
/// a backend whose purpose is to be the far end of one qualified path.
#[derive(Debug, Default)]
pub struct MemoryBackend {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    records: BTreeMap<RecordId, Record>,
    journal: Vec<JournalEntry>,
    next_note: u64,
}

impl MemoryBackend {
    /// An empty backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a record. Its notes are taken as given and are not
    /// journaled: this is the operator loading data, not a write on the path.
    ///
    /// # Errors
    /// [`RecordError`] when the record is over the bounds a stored record
    /// keeps, so that no seed can make a record the path cannot read.
    pub fn seed(&self, record: Record) -> Result<(), RecordError> {
        record.check_bounds()?;
        let mut state = self.lock();
        let max_note = record.notes.iter().map(|n| n.id.0).max().unwrap_or(0);
        let next_note = max_note
            .checked_add(1)
            .ok_or(RecordError::NoteIdExhausted)?;
        state.next_note = state.next_note.max(next_note);
        state.records.insert(record.id.clone(), record);
        Ok(())
    }

    /// The journal, oldest first.
    #[must_use]
    pub fn journal(&self) -> Vec<JournalEntry> {
        self.lock().journal.clone()
    }

    /// The operator's undo: removes a note the path wrote and marks it
    /// retracted in the journal. The key stays spent, so a retry of the
    /// retracted write does not write it again.
    ///
    /// This is not a tool. Nothing an agent can call reaches it.
    ///
    /// # Errors
    /// [`BackendError::NotFound`] when the record or the note does not exist,
    /// or the note was already retracted.
    pub fn retract(&self, record: &RecordId, note: NoteId) -> Result<Note, BackendError> {
        let mut state = self.lock();
        let entry = state
            .journal
            .iter_mut()
            .find(|e| e.record == *record && e.note.id == note && !e.retracted)
            .ok_or(BackendError::NotFound)?;
        entry.retracted = true;
        let removed = entry.note.clone();
        let stored = state
            .records
            .get_mut(record)
            .ok_or(BackendError::NotFound)?;
        stored.notes.retain(|n| n.id != note);
        Ok(removed)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // A poisoned lock means a panic while the state was held. The data is
        // a map and a vector that are each changed in one step, so what is
        // there is whole; refusing every later call would turn one failed
        // request into an outage of the backend.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn read_now(&self, id: &RecordId) -> Result<Record, BackendError> {
        self.lock()
            .records
            .get(id)
            .cloned()
            .ok_or(BackendError::NotFound)
    }

    fn annotate_now(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
    ) -> Result<Annotation, BackendError> {
        let mut state = self.lock();
        // The key is checked against the journal, not only against the notes
        // still on the record: a retracted note's key stays spent.
        if let Some(earlier) = state
            .journal
            .iter()
            .find(|e| e.record == *id && e.note.key == key)
        {
            if earlier.note.text != text {
                return Err(BackendError::Conflict);
            }
            return Ok(Annotation {
                record: id.clone(),
                note: earlier.note.id,
                replayed: true,
            });
        }
        let held = state
            .records
            .get(id)
            .ok_or(BackendError::NotFound)?
            .notes
            .len();
        if held >= MAX_NOTES_PER_RECORD {
            return Err(BackendError::Full);
        }
        let note_id = NoteId(state.next_note);
        let note = Note {
            id: note_id,
            text,
            key,
        };
        // Check the complete candidate before changing the record or journal.
        // The stored body can expand sixfold when the socket serialises it.
        let mut updated = state
            .records
            .get(id)
            .cloned()
            .ok_or(BackendError::NotFound)?;
        updated.notes.push(note.clone());
        updated.check_bounds().map_err(|_| BackendError::Full)?;
        state.next_note = state.next_note.checked_add(1).ok_or(BackendError::Full)?;
        state.journal.push(JournalEntry {
            record: id.clone(),
            note: note.clone(),
            retracted: false,
        });
        state.records.insert(id.clone(), updated);
        Ok(Annotation {
            record: id.clone(),
            note: note_id,
            replayed: false,
        })
    }
}

impl BackendPort for MemoryBackend {
    fn read(&self, id: &RecordId) -> BackendFuture<'_, Record> {
        let result = self.read_now(id);
        Box::pin(async move { result })
    }

    fn annotate(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
    ) -> BackendFuture<'_, Annotation> {
        let result = self.annotate_now(id, text, key);
        Box::pin(async move { result })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(text: &str) -> RecordId {
        RecordId::parse(text).unwrap_or_else(|e| panic!("{e}"))
    }

    fn key(text: &str) -> IdempotencyKey {
        IdempotencyKey::parse(text).unwrap_or_else(|e| panic!("{e}"))
    }

    fn text(text: &str) -> NoteText {
        NoteText::parse(text).unwrap_or_else(|e| panic!("{e}"))
    }

    fn backend() -> MemoryBackend {
        let backend = MemoryBackend::new();
        backend
            .seed(Record {
                id: id("inv-1"),
                body: "invoice one".to_owned(),
                notes: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("{e}"));
        backend
    }

    #[test]
    fn a_write_is_made_once_per_key_and_a_different_text_under_the_key_is_refused() {
        let backend = backend();
        let first = backend
            .annotate_now(&id("inv-1"), text("paid"), key("k1"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!first.replayed);
        let again = backend
            .annotate_now(&id("inv-1"), text("paid"), key("k1"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(again.replayed);
        assert_eq!(again.note, first.note);
        assert_eq!(
            backend.annotate_now(&id("inv-1"), text("unpaid"), key("k1")),
            Err(BackendError::Conflict)
        );
        let record = backend
            .read_now(&id("inv-1"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(record.notes.len(), 1);
        assert_eq!(backend.journal().len(), 1);
    }

    #[test]
    fn the_operator_can_retract_a_note_and_the_key_stays_spent() {
        let backend = backend();
        let written = backend
            .annotate_now(&id("inv-1"), text("paid"), key("k1"))
            .unwrap_or_else(|e| panic!("{e}"));
        let removed = backend
            .retract(&id("inv-1"), written.note)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(removed.text, text("paid"));
        assert!(
            backend
                .read_now(&id("inv-1"))
                .unwrap_or_else(|e| panic!("{e}"))
                .notes
                .is_empty()
        );
        assert_eq!(
            backend.retract(&id("inv-1"), written.note),
            Err(BackendError::NotFound)
        );
        // The retried write is the retracted one: nothing is written again.
        let retry = backend
            .annotate_now(&id("inv-1"), text("paid"), key("k1"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(retry.replayed);
        assert!(
            backend
                .read_now(&id("inv-1"))
                .unwrap_or_else(|e| panic!("{e}"))
                .notes
                .is_empty()
        );
        assert!(backend.journal()[0].retracted);
    }

    #[test]
    fn an_unknown_record_is_not_found_for_reads_and_writes() {
        let backend = backend();
        assert_eq!(backend.read_now(&id("nope")), Err(BackendError::NotFound));
        assert_eq!(
            backend.annotate_now(&id("nope"), text("x"), key("k")),
            Err(BackendError::NotFound)
        );
        assert!(backend.journal().is_empty());
    }

    #[test]
    fn an_append_that_exceeds_the_wire_limit_changes_neither_record_nor_journal() {
        let backend = MemoryBackend::new();
        let record_id = id("control-heavy");
        backend
            .seed(Record {
                id: record_id.clone(),
                body: "\0".repeat(crate::record::MAX_RECORD_BODY_BYTES),
                notes: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("{e}"));
        let escaped = text(&"\t".repeat(crate::record::MAX_NOTE_BYTES));
        backend
            .annotate_now(&record_id, escaped.clone(), key("first"))
            .unwrap_or_else(|e| panic!("{e}"));
        let before = backend
            .read_now(&record_id)
            .unwrap_or_else(|e| panic!("{e}"));
        let journal = backend.journal();
        let next_note = backend.lock().next_note;

        assert_eq!(
            backend.annotate_now(&record_id, escaped, key("overflow")),
            Err(BackendError::Full)
        );
        assert_eq!(backend.read_now(&record_id), Ok(before.clone()));
        assert_eq!(backend.journal(), journal);
        assert_eq!(backend.lock().next_note, next_note);
        assert!(
            serde_json::to_vec(&before)
                .unwrap_or_else(|e| panic!("{e}"))
                .len()
                <= crate::uds::MAX_BODY_BYTES
        );
    }

    #[test]
    fn exhausted_seed_note_identifiers_cannot_be_reused() {
        let backend = backend();
        let record = |note_id| Record {
            id: id("last-identifier"),
            body: "record".to_owned(),
            notes: vec![Note {
                id: NoteId(note_id),
                text: text("seed"),
                key: key("seed"),
            }],
        };
        let before = backend.lock().next_note;
        assert_eq!(
            backend.seed(record(u64::MAX)),
            Err(RecordError::NoteIdExhausted)
        );
        assert_eq!(backend.lock().next_note, before);
        assert_eq!(
            backend.read_now(&id("last-identifier")),
            Err(BackendError::NotFound)
        );

        let last = record(u64::MAX - 1);
        backend.seed(last.clone()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            backend.annotate_now(&last.id, text("another"), key("another")),
            Err(BackendError::Full)
        );
        assert_eq!(backend.read_now(&last.id), Ok(last));
        assert!(backend.journal().is_empty());
    }
}
