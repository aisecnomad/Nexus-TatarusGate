//! Canonical payload signing and verified, append-only local journals.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use rustix::time::{ClockId, clock_gettime};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_crypto::{PublicKey, SignatureAlgorithm, SigningKey};

use crate::local_file;

pub(crate) const MAX_RECORD_BYTES: usize = 8 * 1024;
pub(crate) const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Local monotonic clock reading for comparisons between processes on this host.
pub fn monotonic_ns() -> Option<u64> {
    let now = clock_gettime(ClockId::Monotonic);
    u64::try_from(now.tv_sec)
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(u64::try_from(now.tv_nsec).ok()?)
}

pub(crate) fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(canonical_bytes_of(value)?)
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    tatarus_crypto::sha256(bytes).to_hex()
}

pub(crate) fn require_ed25519(key: &PublicKey) -> Result<()> {
    ensure!(
        key.algorithm() == SignatureAlgorithm::Ed25519,
        "expected an Ed25519 verification key"
    );
    Ok(())
}

pub(crate) fn verify_signature(key: &PublicKey, data: &[u8], signature: &str) -> Result<()> {
    require_ed25519(key)?;
    let mut bytes = [0; 64];
    hex::decode_to_slice(signature, &mut bytes).context("invalid signature encoding")?;
    key.verify(data, &bytes)
        .context("signature verification failed")
}

/// [`Journal::open`] verified every record and none is the retained
/// checkpoint. The callers name the checkpoint in their own words
/// ([`name_missing_checkpoint`]).
#[derive(Debug, thiserror::Error)]
#[error("journal does not include the retained checkpoint")]
pub(crate) struct CheckpointMissing;

/// Replace a [`CheckpointMissing`] error with `message`, and leave any other
/// error as it is.
pub(crate) fn name_missing_checkpoint(
    error: anyhow::Error,
    message: &'static str,
) -> anyhow::Error {
    if error.is::<CheckpointMissing>() {
        anyhow::Error::msg(message)
    } else {
        error
    }
}

pub(crate) fn validate_id(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 256
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b)),
        "invalid identifier"
    );
    Ok(())
}

/// Verified cursor for replay or an independently retained checkpoint.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    /// Number of entries verified in this history.
    pub sequence: u64,
    /// Lowercase SHA-256 hash of the final body, absent for an empty history.
    pub hash: Option<String>,
}

/// A journal entry with its canonical body hash and signature.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record<T> {
    /// Payload and chain metadata authenticated by the signature.
    pub body: Body<T>,
    /// Lowercase SHA-256 hash of the canonical body.
    pub hash: String,
    /// Hex-encoded Ed25519 signature over the canonical body.
    pub signature: String,
}

/// Chain metadata and application payload covered by a record signature.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Body<T> {
    /// Versioned protocol domain.
    pub domain: String,
    /// Cluster or node identifier naming the journal.
    pub stream: String,
    /// One-based sequence within that journal.
    pub sequence: u64,
    /// Committed body hash of the previous record, absent at the start.
    pub previous_hash: Option<String>,
    /// Revocation statement or decision receipt.
    pub payload: T,
}

impl<T: Serialize> Record<T> {
    pub(crate) fn verify_signed(&self, domain: &str, stream: &str, key: &PublicKey) -> Result<()> {
        ensure!(
            self.body.domain == domain && self.body.stream == stream,
            "wrong record domain or stream"
        );
        ensure!(
            (1..=MAX_SAFE_INTEGER).contains(&self.body.sequence),
            "invalid record sequence"
        );
        let encoded = canonical(&self.body)?;
        ensure!(sha256(&encoded) == self.hash, "record hash mismatch");
        verify_signature(key, &encoded, &self.signature)
    }
}

impl Head {
    /// Whether this is a well-formed cursor into a nonempty history: a
    /// sequence in the interoperable range and a lowercase SHA-256 hash.
    /// A chain that has been compacted into segments can run past any one
    /// file's record limit, so this check does not bound the sequence by it.
    pub(crate) fn is_cursor(&self) -> bool {
        (1..=MAX_SAFE_INTEGER).contains(&self.sequence)
            && self.hash.as_deref().is_some_and(|hash| {
                hash.len() == 64
                    && hash
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
    }

    /// Whether this is the empty head or a well-formed cursor.
    pub(crate) fn is_well_formed(&self) -> bool {
        (self.sequence == 0 && self.hash.is_none()) || self.is_cursor()
    }

    pub(crate) fn is_checkpoint(&self, limit: usize) -> bool {
        self.sequence <= limit as u64 && self.is_cursor()
    }

    pub(crate) fn advance<T: Serialize>(
        &mut self,
        record: &Record<T>,
        domain: &str,
        stream: &str,
        key: &PublicKey,
    ) -> Result<()> {
        let body = &record.body;
        ensure!(
            self.sequence.checked_add(1) == Some(body.sequence),
            "record sequence gap or replay"
        );
        ensure!(
            body.previous_hash == self.hash,
            "record predecessor mismatch"
        );
        record.verify_signed(domain, stream, key)?;
        self.sequence = body.sequence;
        self.hash = Some(record.hash.clone());
        Ok(())
    }
}

/// What a file of signed records is a segment of: the protocol domain, the
/// stream it names, the head its first record must continue (empty for a
/// whole chain, a signed anchor for a compacted segment) and the most
/// records the one file may hold after that head.
#[derive(Clone, Copy)]
pub(crate) struct Segment<'a> {
    pub(crate) domain: &'static str,
    pub(crate) stream: &'a str,
    pub(crate) start: &'a Head,
    pub(crate) limit: usize,
}

/// An exclusively locked, append-only journal of signed records, one
/// canonical JSON record per line.
pub(crate) struct Journal<T> {
    file: File,
    domain: &'static str,
    stream: String,
    key: SigningKey,
    head: Head,
    /// The head this file continues from: empty for a whole chain, the
    /// anchor of a compacted segment otherwise.
    start: Head,
    failed: bool,
    /// The most records this one file may hold after its start.
    limit: usize,
    /// What [`Journal::open`] did about bytes after the last newline.
    tail_repair: Option<TailRepair>,
    marker: std::marker::PhantomData<T>,
}

/// What opening or repairing a journal did about the bytes after its last
/// newline.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TailRepair {
    /// The bytes were not a complete record, as an interrupted append leaves
    /// them, and were removed.
    Removed {
        /// How many bytes were removed.
        bytes: u64,
    },
    /// The bytes were a complete record that verified and continued the
    /// chain, with its terminating newline missing (`replaced_bytes` 0) or
    /// one damaged byte in the newline's place (`replaced_bytes` 1). The
    /// newline was restored and the record kept.
    Restored {
        /// The sequence number of the record that was kept.
        sequence: u64,
        /// How many damaged bytes the newline replaced.
        replaced_bytes: u64,
    },
}

impl<T: Serialize + DeserializeOwned> Journal<T> {
    /// Opens the journal at `path`, takes the writer's lock, verifies every
    /// record in it and hands each to `visit` in order.
    ///
    /// `start` is the head the file's first record must continue: the empty
    /// head for a whole chain, or the signed anchor of a compacted segment.
    /// `limit` bounds the records in this one file, not the chain's sequence.
    /// A `checkpoint`, when given, must be `start` or a record in the file,
    /// and it is looked for before anything in the file is changed.
    ///
    /// # Recovery
    ///
    /// Every newline-terminated line must be a canonical, signed record that
    /// continues the chain, or opening fails and the file is left as it is.
    /// Bytes after the last newline are an unterminated final line, refused
    /// as oversized at [`MAX_RECORD_BYTES`] or more. Otherwise:
    ///
    /// - If the line, or the line without its last byte, parses as a
    ///   record, that record must be canonical, verify and continue the
    ///   chain (or opening fails with the file untouched), and it is kept:
    ///   it is replayed like any other record and its newline is restored
    ///   (replacing the one damaged byte in the second case). An interrupted
    ///   append can leave a complete record without its newline, and then
    ///   that record was not acknowledged; but one damaged byte on the
    ///   newline of an acknowledged record looks the same, and keeping a
    ///   kill that was not acknowledged is the safe direction. A complete
    ///   record followed by one more byte is never what an interrupted
    ///   append leaves.
    /// - Otherwise the line is what an interrupted append leaves behind and
    ///   it is removed: the file is truncated to the end of its last complete
    ///   record and synchronised, and so is its directory.
    ///
    /// [`Journal::tail_repair`] says which, if either, happened.
    ///
    /// [`Journal::append`] writes a record and its newline with one write and
    /// returns `Ok` only after `fdatasync` has returned, and appends are
    /// sequential under the lock, so at most one record is ever in flight
    /// and every earlier record was synchronised before it was written. A
    /// removed line therefore held no acknowledged record unless the disk
    /// damaged more than the newline of the last one: damage that leaves
    /// the final record unparseable cannot be told from an interrupted
    /// append. A retained checkpoint at that record makes opening fail
    /// instead, before anything is removed.
    ///
    /// Nothing else is repaired. Two malformed lines, a malformed line
    /// followed by a valid record, a record with a bad hash or signature and
    /// a record that breaks the chain each contain a newline-terminated line
    /// that does not verify, and opening fails on it before anything is
    /// truncated. Those are for a person to judge, with an independently
    /// retained checkpoint and `tatarusctl repair-journal`
    /// ([`repair_torn_tail`]), which repairs an unterminated final line in
    /// the same way only once the checkpoint is found in the verified
    /// history.
    pub(crate) fn open(
        path: &Path,
        segment: &Segment<'_>,
        key: SigningKey,
        create: bool,
        checkpoint: Option<&Head>,
        mut visit: impl FnMut(Record<T>) -> Result<()>,
    ) -> Result<Self> {
        require_ed25519(&key.public_key())?;
        validate_id(segment.stream)?;
        ensure!(
            segment.start.is_well_formed(),
            "invalid journal segment anchor"
        );
        let mut file = local_file::open_journal(path, create)?;
        file.try_lock().context("journal already in use")?;
        // A durable record also needs a durable directory entry for a new file.
        file.sync_all()?;
        local_file::sync_parent(path)?;
        let mut checkpoint_found = checkpoint.is_none_or(|checkpoint| checkpoint == segment.start);
        let verified = scan(&mut file, segment, &key.public_key(), |record| {
            checkpoint_found |= checkpoint.is_some_and(|checkpoint| {
                record.body.sequence == checkpoint.sequence
                    && checkpoint.hash.as_deref() == Some(record.hash.as_str())
            });
            visit(record)
        })?;
        // Before the tail is touched: a checkpoint past the verified records
        // means the journal lost what it promised, and the bytes stay for a
        // person to read.
        ensure!(checkpoint_found, CheckpointMissing);
        let tail_repair = repair_tail(&mut file, path, &verified)?;
        Ok(Self {
            file,
            domain: segment.domain,
            stream: segment.stream.into(),
            key,
            head: verified.head,
            start: segment.start.clone(),
            failed: false,
            limit: segment.limit,
            tail_repair,
            marker: std::marker::PhantomData,
        })
    }

    /// Moves this writer onto a new, empty segment file at `path` that
    /// continues from `start`, which must be this journal's current head.
    /// The old file's lock is released only once the new file is locked and
    /// verified empty, so a failure leaves this writer on its old file.
    pub(crate) fn restart(&mut self, path: &Path, start: &Head) -> Result<()> {
        self.require_healthy()?;
        ensure!(
            &self.head == start,
            "a new segment must continue from the journal head"
        );
        let mut file = local_file::open_journal(path, false)?;
        file.try_lock()
            .context("new journal segment already in use")?;
        let segment = Segment {
            domain: self.domain,
            stream: &self.stream,
            start,
            limit: self.limit,
        };
        let verified = scan::<T>(&mut file, &segment, &self.key.public_key(), |_| Ok(()))?;
        ensure!(
            verified.head == *start
                && matches!(verified.tail, Tail::Clean)
                && verified.complete_bytes == 0,
            "new journal segment is not empty"
        );
        file.sync_all()?;
        local_file::sync_parent(path)?;
        self.file = file;
        self.start = start.clone();
        self.tail_repair = None;
        Ok(())
    }

    /// Stops this writer until operator recovery: used when the on-disk
    /// layout no longer matches the file this writer holds.
    pub(crate) fn mark_failed(&mut self) {
        self.failed = true;
    }

    /// How many records this file holds after its start.
    pub(crate) fn records_in_file(&self) -> u64 {
        self.head.sequence.saturating_sub(self.start.sequence)
    }

    /// What [`Journal::open`] did about bytes after the last newline, or
    /// `None` when the journal ended on a newline. The journal's owners
    /// expose it so that their operator hears about every repair.
    pub(crate) fn tail_repair(&self) -> Option<TailRepair> {
        self.tail_repair
    }

    pub(crate) fn append(&mut self, payload: T) -> Result<Record<T>> {
        self.append_with_timing(payload, false)
            .map(|(record, _)| record)
    }

    pub(crate) fn append_with_timing(
        &mut self,
        payload: T,
        measure: bool,
    ) -> Result<(Record<T>, Option<u64>)> {
        self.require_healthy()?;
        ensure!(
            self.records_in_file() < self.limit as u64,
            "journal record limit reached"
        );
        let sequence = self
            .head
            .sequence
            .checked_add(1)
            .context("sequence overflow")?;
        ensure!(
            sequence <= MAX_SAFE_INTEGER,
            "sequence exceeds interoperable range"
        );

        let body = Body {
            domain: self.domain.into(),
            stream: self.stream.clone(),
            sequence,
            previous_hash: self.head.hash.clone(),
            payload,
        };
        let encoded = canonical(&body)?;
        let record = Record {
            body,
            hash: sha256(&encoded),
            signature: hex::encode(self.key.sign(&encoded)?),
        };
        let mut line = canonical(&record)?;
        line.push(b'\n');
        ensure!(line.len() <= MAX_RECORD_BYTES, "journal record too large");

        if let Err(error) = self
            .file
            .write_all(&line)
            .and_then(|()| self.file.sync_data())
        {
            self.failed = true;
            return Err(error).context("durable journal append failed");
        }
        // Capture the commit boundary before publishing the new in-memory head.
        let committed_at = if measure { monotonic_ns() } else { None };
        self.head = Head {
            sequence,
            hash: Some(record.hash.clone()),
        };
        Ok((record, committed_at))
    }

    pub(crate) fn head(&self) -> &Head {
        &self.head
    }

    pub(crate) fn signing_key(&self) -> Result<&SigningKey> {
        self.require_healthy()?;
        Ok(&self.key)
    }

    pub(crate) fn require_healthy(&self) -> Result<()> {
        ensure!(!self.failed, "journal requires operator recovery");
        Ok(())
    }
}

/// Verifies a journal without changing it, as a reader does. An unterminated
/// final line is refused, even one that holds a complete record: only
/// [`Journal::open`], which holds the writer's lock, or [`repair_torn_tail`]
/// repairs one.
pub(crate) fn replay<T: Serialize + DeserializeOwned>(
    file: &mut File,
    segment: &Segment<'_>,
    key: &PublicKey,
    visit: impl FnMut(Record<T>) -> Result<()>,
) -> Result<Head> {
    let verified = scan(file, segment, key, visit)?;
    ensure!(
        matches!(verified.tail, Tail::Clean),
        "incomplete journal record"
    );
    Ok(verified.head)
}

/// Makes the bytes after the last newline whole, as [`Journal::open`]
/// describes, and makes the result durable in the file and its directory.
/// `file` is open for appending, so the restored newline lands at its end.
fn repair_tail(file: &mut File, path: &Path, verified: &Scan) -> Result<Option<TailRepair>> {
    let repair = match verified.tail {
        Tail::Clean => return Ok(None),
        Tail::Torn { bytes } => {
            file.set_len(verified.complete_bytes)
                .context("truncate the journal's incomplete final line")?;
            TailRepair::Removed { bytes }
        }
        Tail::Unterminated {
            record_bytes,
            damaged_bytes,
        } => {
            if damaged_bytes != 0 {
                let end = verified
                    .complete_bytes
                    .checked_add(record_bytes)
                    .context("journal byte position overflow")?;
                file.set_len(end)
                    .context("remove the damaged byte after the journal's final record")?;
            }
            file.write_all(b"\n")
                .context("restore the newline after the journal's final record")?;
            TailRepair::Restored {
                sequence: verified.head.sequence,
                replaced_bytes: damaged_bytes,
            }
        }
    };
    file.sync_all()?;
    local_file::sync_parent(path)?;
    Ok(Some(repair))
}

/// Repairs the file at `path` as [`Journal::open`] would, but only once the
/// retained `checkpoint` is found in its verified history. The segment's
/// `start` is the head the file continues from (the empty head for a whole
/// chain, the signed anchor of a compacted segment). A checkpoint equal to a
/// segment's anchor counts as found, since the anchor was verified before
/// this call. The empty head counts as found only while the file holds no
/// complete record: that is how an independently recorded empty head
/// recovers a torn first append without standing in for a real checkpoint.
pub(crate) fn repair_torn_tail<T: Serialize + DeserializeOwned>(
    path: &Path,
    segment: &Segment<'_>,
    key: &PublicKey,
    checkpoint: &Head,
    mut visit: impl FnMut(Record<T>) -> Result<()>,
) -> Result<(Head, Option<TailRepair>)> {
    let start = segment.start;
    require_ed25519(key)?;
    validate_id(segment.stream)?;
    ensure!(start.is_well_formed(), "invalid journal segment anchor");
    ensure!(
        checkpoint.is_well_formed(),
        "invalid retained journal checkpoint"
    );

    let mut file = local_file::open_journal(path, false)?;
    file.try_lock().context("journal already in use")?;
    let mut checkpoint_found = false;
    let verified = scan(&mut file, segment, key, |record| {
        checkpoint_found |= record.body.sequence == checkpoint.sequence
            && checkpoint.hash.as_ref() == Some(&record.hash);
        visit(record)
    })?;
    ensure!(
        checkpoint_found
            || (checkpoint == start && (start.sequence > 0 || verified.head == *start)),
        "journal does not include the retained revocation checkpoint"
    );

    let repair = repair_tail(&mut file, path, &verified)?;
    if repair.is_none() {
        // Sync even on a clean retry after a previous truncation failed to sync.
        file.sync_all()?;
        local_file::sync_parent(path)?;
    }
    Ok((verified.head, repair))
}

/// What a pass over a journal found. Every newline-terminated line verified
/// and continued the chain, or the pass failed.
#[derive(Default)]
struct Scan {
    /// The head after the last record, including a complete record in an
    /// unterminated final line.
    head: Head,
    /// The length of the file up to and including the last newline.
    complete_bytes: u64,
    /// What follows the last newline.
    tail: Tail,
}

/// The bytes after a journal's last newline, which are shorter than
/// [`MAX_RECORD_BYTES`].
#[derive(Clone, Copy, Default)]
enum Tail {
    /// None: the file ends on a newline or is empty.
    #[default]
    Clean,
    /// Bytes that are not a complete record.
    Torn {
        /// How many there are.
        bytes: u64,
    },
    /// A complete record that verified and continued the chain, without its
    /// newline, followed by `damaged_bytes` (0 or 1) other bytes.
    Unterminated {
        /// The length of the record.
        record_bytes: u64,
        /// How many bytes follow it.
        damaged_bytes: u64,
    },
}

fn record_limits() -> Limits {
    Limits {
        max_bytes: MAX_RECORD_BYTES,
        ..Limits::DEFAULT
    }
}

fn scan<T: Serialize + DeserializeOwned>(
    file: &mut File,
    segment: &Segment<'_>,
    key: &PublicKey,
    mut visit: impl FnMut(Record<T>) -> Result<()>,
) -> Result<Scan> {
    let Segment {
        domain,
        stream,
        start,
        limit,
    } = *segment;
    let mut reader = BufReader::new(file);
    let mut verified = Scan {
        head: start.clone(),
        ..Scan::default()
    };
    let mut line = Vec::new();
    loop {
        line.clear();
        let size = (&mut reader)
            .take(MAX_RECORD_BYTES as u64)
            .read_until(b'\n', &mut line)?;
        if size == 0 {
            return Ok(verified);
        }
        if line.last() != Some(&b'\n') {
            ensure!(size < MAX_RECORD_BYTES, "oversized journal record");
            verified.tail = unterminated(&line, &mut verified.head, segment, key, &mut visit)?;
            return Ok(verified);
        }
        line.pop();
        ensure!(
            verified.head.sequence.saturating_sub(start.sequence) < limit as u64,
            "journal record limit reached"
        );
        let record: Record<T> = parse_as(&line, &record_limits())?;
        ensure!(canonical(&record)? == line, "noncanonical journal record");
        verified.head.advance(&record, domain, stream, key)?;
        visit(record)?;
        verified.complete_bytes = verified
            .complete_bytes
            .checked_add(size as u64)
            .context("journal byte position overflow")?;
    }
}

/// Classifies an unterminated final line: a complete record (possibly with
/// one damaged byte where its newline belongs), which must verify and
/// continue the chain and is handed to `visit`, or the remains of an
/// interrupted append.
fn unterminated<T: Serialize + DeserializeOwned>(
    line: &[u8],
    head: &mut Head,
    segment: &Segment<'_>,
    key: &PublicKey,
    visit: &mut impl FnMut(Record<T>) -> Result<()>,
) -> Result<Tail> {
    let without_last = line.split_last().map_or(&[][..], |(_, rest)| rest);
    for (bytes, damaged_bytes) in [(line, 0), (without_last, 1)] {
        // A proper prefix of a record never parses, so whatever parses here
        // is a whole record and is held to every rule a terminated one is.
        let Ok(record) = parse_as::<Record<T>>(bytes, &record_limits()) else {
            continue;
        };
        ensure!(
            canonical(&record)? == bytes,
            "noncanonical final journal record"
        );
        ensure!(
            head.sequence.saturating_sub(segment.start.sequence) < segment.limit as u64,
            "journal record limit reached"
        );
        head.advance(&record, segment.domain, segment.stream, key)?;
        visit(record)?;
        return Ok(Tail::Unterminated {
            record_bytes: u64::try_from(bytes.len())?,
            damaged_bytes,
        });
    }
    Ok(Tail::Torn {
        bytes: u64::try_from(line.len())?,
    })
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    use super::*;

    #[derive(Debug, Serialize, Deserialize)]
    struct Note {
        text: String,
    }

    const DOMAIN: &str = "test/journal/v1";

    fn key() -> SigningKey {
        crate::signing_key_from_seed(&[7; 32]).unwrap()
    }

    fn segment<'a>(start: &'a Head, limit: usize) -> Segment<'a> {
        Segment {
            domain: DOMAIN,
            stream: "stream-a",
            start,
            limit,
        }
    }

    fn open(path: &Path, create: bool, seen: &mut Vec<u64>) -> Result<Journal<Note>> {
        Journal::open(
            path,
            &segment(&Head::default(), 16),
            key(),
            create,
            None,
            |record| {
                seen.push(record.body.sequence);
                Ok(())
            },
        )
    }

    #[test]
    fn open_removes_one_unterminated_final_line_and_reports_how_much() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let mut seen = Vec::new();
        let mut journal = open(&path, true, &mut seen).unwrap();
        assert_eq!(journal.tail_repair(), None);
        journal.append(Note { text: "one".into() }).unwrap();
        let second = journal.append(Note { text: "two".into() }).unwrap();
        drop(journal);
        let complete = fs::read(&path).unwrap();
        let torn = b"{\"body\":{\"dom";
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(torn)
            .unwrap();

        let mut seen = Vec::new();
        let journal = open(&path, false, &mut seen).unwrap();
        assert_eq!(
            journal.tail_repair(),
            Some(TailRepair::Removed {
                bytes: u64::try_from(torn.len()).unwrap()
            })
        );
        assert_eq!(seen, vec![1, 2]);
        assert_eq!(journal.head().sequence, 2);
        assert_eq!(journal.head().hash.as_deref(), Some(second.hash.as_str()));
        assert_eq!(fs::read(&path).unwrap(), complete);
        drop(journal);

        let journal = open(&path, false, &mut Vec::new()).unwrap();
        assert_eq!(journal.tail_repair(), None);
        assert_eq!(fs::read(&path).unwrap(), complete);
    }

    #[test]
    fn open_refuses_anything_but_one_unterminated_final_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let mut journal = open(&path, true, &mut Vec::new()).unwrap();
        journal.append(Note { text: "one".into() }).unwrap();
        let first = fs::read(&path).unwrap();
        journal.append(Note { text: "two".into() }).unwrap();
        drop(journal);
        let complete = fs::read(&path).unwrap();
        let second_line = complete[first.len()..].to_vec();
        let damaged: Vec<Vec<u8>> = vec![
            // Two unterminated lines: the first is a malformed complete line.
            [complete.as_slice(), b"{\"body\":\n{\"body\":"].concat(),
            // A malformed line before a record that verifies.
            [first.as_slice(), b"{}\n", second_line.as_slice()].concat(),
            // A torn line, a newline, then a record that verifies.
            [
                first.as_slice(),
                &second_line[..10],
                b"\n",
                second_line.as_slice(),
            ]
            .concat(),
            // An unterminated line as long as the largest record.
            [complete.as_slice(), vec![b'x'; MAX_RECORD_BYTES].as_slice()].concat(),
            // A record that breaks the chain: the first one again.
            [complete.as_slice(), &first].concat(),
            // The same record again without its newline, and with a damaged
            // byte in its place: a complete record in the final line is held
            // to the chain like any other.
            [complete.as_slice(), &first[..first.len() - 1]].concat(),
            [complete.as_slice(), &first[..first.len() - 1], b"x"].concat(),
        ];
        for bytes in damaged {
            fs::write(&path, &bytes).unwrap();
            assert!(open(&path, false, &mut Vec::new()).is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes, "the file was changed");
        }
    }

    #[test]
    fn open_keeps_a_complete_final_record_and_restores_its_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let mut journal = open(&path, true, &mut Vec::new()).unwrap();
        journal.append(Note { text: "one".into() }).unwrap();
        let first = fs::read(&path).unwrap();
        let second = journal.append(Note { text: "two".into() }).unwrap();
        drop(journal);
        let complete = fs::read(&path).unwrap();
        let record = &complete[first.len()..complete.len() - 1];

        // The newline is missing, or one bit of it is flipped: the record
        // verifies and is kept, and the newline is put back.
        let mut damaged = vec![(record.to_vec(), 0)];
        for bit in 0..8 {
            damaged.push(([record, &[b'\n' ^ (1 << bit)]].concat(), 1));
        }
        for (tail, replaced_bytes) in damaged {
            fs::write(&path, [first.as_slice(), &tail].concat()).unwrap();
            let mut seen = Vec::new();
            let journal = open(&path, false, &mut seen).unwrap();
            assert_eq!(seen, vec![1, 2]);
            assert_eq!(journal.head().hash.as_deref(), Some(second.hash.as_str()));
            assert_eq!(
                journal.tail_repair(),
                Some(TailRepair::Restored {
                    sequence: 2,
                    replaced_bytes
                })
            );
            drop(journal);
            assert_eq!(fs::read(&path).unwrap(), complete);
        }

        // A checkpoint is looked for before the tail is touched: a torn line
        // where the checkpoint's record should be refuses and stays.
        let checkpoint = Head {
            sequence: 2,
            hash: Some(second.hash.clone()),
        };
        let torn = [first.as_slice(), &record[..record.len() - 1]].concat();
        fs::write(&path, &torn).unwrap();
        let reopened = Journal::<Note>::open(
            &path,
            &segment(&Head::default(), 16),
            key(),
            false,
            Some(&checkpoint),
            |_| Ok(()),
        );
        assert!(reopened.is_err());
        assert_eq!(fs::read(&path).unwrap(), torn, "the file was changed");
        // The same checkpoint is found in a record whose newline is restored.
        fs::write(&path, [first.as_slice(), record].concat()).unwrap();
        let reopened = Journal::<Note>::open(
            &path,
            &segment(&Head::default(), 16),
            key(),
            false,
            Some(&checkpoint),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(reopened.head(), &checkpoint);
        drop(reopened);
        assert_eq!(fs::read(&path).unwrap(), complete);
    }

    #[test]
    fn a_segment_continues_from_its_anchor_and_refuses_a_whole_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let mut journal = open(&path, true, &mut Vec::new()).unwrap();
        journal.append(Note { text: "one".into() }).unwrap();
        journal.append(Note { text: "two".into() }).unwrap();
        let anchor = journal.head().clone();
        assert_eq!(journal.records_in_file(), 2);

        // The writer moves onto an empty segment that continues the chain.
        let segment_path = dir.path().join("segment");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&segment_path)
            .unwrap();
        journal.restart(&segment_path, &anchor).unwrap();
        assert_eq!(journal.records_in_file(), 0);
        let third = journal
            .append(Note {
                text: "three".into(),
            })
            .unwrap();
        assert_eq!(third.body.sequence, 3);
        assert_eq!(third.body.previous_hash, anchor.hash);
        drop(journal);

        // Reopening the segment needs the same anchor; the whole chain's
        // first record does not continue it, and the segment does not start
        // a whole chain.
        let mut seen = Vec::new();
        let reopened = Journal::<Note>::open(
            &segment_path,
            &segment(&anchor, 16),
            key(),
            false,
            None,
            |record| {
                seen.push(record.body.sequence);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(seen, vec![3]);
        assert_eq!(reopened.records_in_file(), 1);
        drop(reopened);
        assert!(open(&segment_path, false, &mut Vec::new()).is_err());
        assert!(
            Journal::<Note>::open(&path, &segment(&anchor, 16), key(), false, None, |_| Ok(()))
                .is_err()
        );
        // A segment's record limit counts records in the file, not the
        // chain's sequence.
        let mut journal = Journal::<Note>::open(
            &segment_path,
            &segment(&anchor, 1),
            key(),
            false,
            None,
            |_| Ok(()),
        )
        .unwrap();
        assert!(
            journal
                .append(Note {
                    text: "four".into()
                })
                .is_err()
        );
    }
}
