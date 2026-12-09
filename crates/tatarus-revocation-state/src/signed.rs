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
    /// How many bytes of an unterminated final line [`Journal::open`] removed.
    repaired_tail_bytes: u64,
    marker: std::marker::PhantomData<T>,
}

impl<T: Serialize + DeserializeOwned> Journal<T> {
    /// Opens the journal at `path`, takes the writer's lock, verifies every
    /// record in it and hands each to `visit` in order.
    ///
    /// `start` is the head the file's first record must continue: the empty
    /// head for a whole chain, or the signed anchor of a compacted segment.
    /// `limit` bounds the records in this one file, not the chain's sequence.
    ///
    /// # Recovery
    ///
    /// Every newline-terminated line must be a canonical, signed record that
    /// continues the chain, or opening fails and the file is left as it is.
    /// Bytes after the last newline are an unterminated final line. When
    /// that line is shorter than [`MAX_RECORD_BYTES`], it is the one thing
    /// an interrupted append can leave behind, and it is removed: the file
    /// is truncated to the end of its last complete record and synchronised,
    /// and so is its directory. [`Journal::repaired_tail_bytes`] says how
    /// much was removed.
    ///
    /// Removing it loses nothing that was promised. [`Journal::append`]
    /// writes a record and its newline with one write and returns `Ok` only
    /// after `fdatasync` has returned, so a record whose newline is not on
    /// disk was never acknowledged; a record that is on disk whole is
    /// replayed like any other, whether or not its acknowledgement was
    /// sent. Appends are sequential under the lock, so at most one record
    /// is ever in flight, and every earlier record was synchronised before
    /// it was written.
    ///
    /// Nothing else is repaired. An unterminated line of
    /// [`MAX_RECORD_BYTES`] or more cannot come from one append and is
    /// refused as oversized. Two malformed lines, a malformed line followed
    /// by a valid record, a record with a bad hash or signature and a record
    /// that breaks the chain each contain a newline-terminated line that
    /// does not verify, and opening fails on it before anything is
    /// truncated. Those are for a person to judge, with an independently
    /// retained checkpoint and `tatarusctl repair-journal`
    /// ([`repair_torn_tail`]), which removes an unterminated final line only
    /// once the checkpoint is found in the verified history.
    pub(crate) fn open(
        path: &Path,
        segment: &Segment<'_>,
        key: SigningKey,
        create: bool,
        visit: impl FnMut(Record<T>) -> Result<()>,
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
        let verified = scan(&mut file, segment, &key.public_key(), visit)?;
        if verified.torn_bytes != 0 {
            truncate_torn_tail(&file, path, verified.complete_bytes)?;
        }
        Ok(Self {
            file,
            domain: segment.domain,
            stream: segment.stream.into(),
            key,
            head: verified.head,
            start: segment.start.clone(),
            failed: false,
            limit: segment.limit,
            repaired_tail_bytes: verified.torn_bytes,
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
            verified.head == *start && verified.torn_bytes == 0 && verified.complete_bytes == 0,
            "new journal segment is not empty"
        );
        file.sync_all()?;
        local_file::sync_parent(path)?;
        self.file = file;
        self.start = start.clone();
        self.repaired_tail_bytes = 0;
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

    /// How many bytes of an unterminated final line [`Journal::open`]
    /// removed, or zero when the journal was complete. A caller that tells
    /// its operator about repairs reads this once after opening.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by this module's tests; the journal's owners (the revocation authority and the receipt spool) do not report it to their operator yet"
        )
    )]
    pub(crate) fn repaired_tail_bytes(&self) -> u64 {
        self.repaired_tail_bytes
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
/// final line is refused: only [`Journal::open`], which holds the writer's
/// lock, or [`repair_torn_tail`] removes one.
pub(crate) fn replay<T: Serialize + DeserializeOwned>(
    file: &mut File,
    segment: &Segment<'_>,
    key: &PublicKey,
    visit: impl FnMut(Record<T>) -> Result<()>,
) -> Result<Head> {
    let verified = scan(file, segment, key, visit)?;
    ensure!(verified.torn_bytes == 0, "incomplete journal record");
    Ok(verified.head)
}

/// Truncates the journal to `complete_bytes`, the end of its last complete
/// record, and makes the new length durable in the file and its directory.
fn truncate_torn_tail(file: &File, path: &Path, complete_bytes: u64) -> Result<()> {
    file.set_len(complete_bytes)
        .context("truncate the journal's incomplete final line")?;
    file.sync_all()?;
    local_file::sync_parent(path)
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
) -> Result<(Head, u64)> {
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

    if verified.torn_bytes != 0 {
        truncate_torn_tail(&file, path, verified.complete_bytes)?;
    } else {
        // Sync even on a clean retry after a previous truncation failed to sync.
        file.sync_all()?;
        local_file::sync_parent(path)?;
    }
    Ok((verified.head, verified.torn_bytes))
}

/// What a pass over a journal found. Every newline-terminated line verified
/// and continued the chain, or the pass failed.
#[derive(Default)]
struct Scan {
    /// The head after the last complete record.
    head: Head,
    /// The length of the file up to and including the last complete record's
    /// newline.
    complete_bytes: u64,
    /// The bytes after the last newline: an unterminated final line, shorter
    /// than [`MAX_RECORD_BYTES`], or zero when the file ends on a newline.
    torn_bytes: u64,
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
        if line.pop() != Some(b'\n') {
            ensure!(size < MAX_RECORD_BYTES, "oversized journal record");
            verified.torn_bytes = size as u64;
            return Ok(verified);
        }
        ensure!(
            verified.head.sequence.saturating_sub(start.sequence) < limit as u64,
            "journal record limit reached"
        );
        let limits = Limits {
            max_bytes: MAX_RECORD_BYTES,
            ..Limits::DEFAULT
        };
        let record: Record<T> = parse_as(&line, &limits)?;
        ensure!(canonical(&record)? == line, "noncanonical journal record");
        verified.head.advance(&record, domain, stream, key)?;
        visit(record)?;
        verified.complete_bytes = verified
            .complete_bytes
            .checked_add(size as u64)
            .context("journal byte position overflow")?;
    }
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
        assert_eq!(journal.repaired_tail_bytes(), 0);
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
            journal.repaired_tail_bytes(),
            u64::try_from(torn.len()).unwrap()
        );
        assert_eq!(seen, vec![1, 2]);
        assert_eq!(journal.head().sequence, 2);
        assert_eq!(journal.head().hash.as_deref(), Some(second.hash.as_str()));
        assert_eq!(fs::read(&path).unwrap(), complete);
        drop(journal);

        let journal = open(&path, false, &mut Vec::new()).unwrap();
        assert_eq!(journal.repaired_tail_bytes(), 0);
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
        ];
        for bytes in damaged {
            fs::write(&path, &bytes).unwrap();
            assert!(open(&path, false, &mut Vec::new()).is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes, "the file was changed");
        }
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
            Journal::<Note>::open(&path, &segment(&anchor, 16), key(), false, |_| Ok(())).is_err()
        );
        // A segment's record limit counts records in the file, not the
        // chain's sequence.
        let mut journal = Journal::<Note>::open(
            &segment_path,
            &segment(&anchor, 1),
            key(),
            false,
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
