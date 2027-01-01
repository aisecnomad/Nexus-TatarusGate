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
    pub(crate) fn is_checkpoint(&self, limit: usize) -> bool {
        (1..=limit as u64).contains(&self.sequence)
            && self.hash.as_deref().is_some_and(|hash| {
                hash.len() == 64
                    && hash
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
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

pub(crate) struct Journal<T> {
    file: File,
    domain: &'static str,
    stream: String,
    key: SigningKey,
    head: Head,
    failed: bool,
    limit: usize,
    marker: std::marker::PhantomData<T>,
}

impl<T: Serialize + DeserializeOwned> Journal<T> {
    pub(crate) fn open(
        path: &Path,
        domain: &'static str,
        stream: &str,
        key: SigningKey,
        limit: usize,
        create: bool,
        visit: impl FnMut(Record<T>) -> Result<()>,
    ) -> Result<Self> {
        require_ed25519(&key.public_key())?;
        validate_id(stream)?;
        let mut file = local_file::open_journal(path, create)?;
        file.try_lock().context("journal already in use")?;
        // A durable record also needs a durable directory entry for a new file.
        file.sync_all()?;
        local_file::sync_parent(path)?;
        let head = replay(&mut file, domain, stream, &key.public_key(), limit, visit)?;
        Ok(Self {
            file,
            domain,
            stream: stream.into(),
            key,
            head,
            failed: false,
            limit,
            marker: std::marker::PhantomData,
        })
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
            self.head.sequence < self.limit as u64,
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

    /// Re-signs `retained_payloads` into a brand-new, owner-private (`0600`),
    /// exclusively locked staging journal, syncs all retained records before
    /// publishing `next_path` atomically without overwriting any existing file,
    /// syncs the parent directory, and switches this writer to the new
    /// generation.
    ///
    /// On any error before publication, the current journal and head remain
    /// untouched, any existing file at `next_path` is untouched, and the
    /// staging file is removed best-effort. After publication, a later
    /// failure leaves the published journal in place and marks this writer
    /// failed so subsequent writes and signed proofs require recovery.
    pub(crate) fn roll_over_into(
        &mut self,
        next_path: &Path,
        retained_payloads: Vec<T>,
    ) -> Result<(Head, Vec<Record<T>>)> {
        self.roll_over_into_with_post_publish(next_path, retained_payloads, local_file::sync_parent)
    }

    fn roll_over_into_with_post_publish<F>(
        &mut self,
        next_path: &Path,
        retained_payloads: Vec<T>,
        post_publish: F,
    ) -> Result<(Head, Vec<Record<T>>)>
    where
        F: FnOnce(&Path) -> Result<()>,
    {
        use std::fs::{self, OpenOptions};
        use std::os::unix::fs::OpenOptionsExt;

        self.require_healthy()?;
        ensure!(
            retained_payloads.len() <= self.limit,
            "retained records exceed journal capacity"
        );
        let file_name = next_path
            .file_name()
            .and_then(|name| name.to_str())
            .context("compacted revocation journal path has no valid file name")?;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let temp_path = next_path.with_file_name(format!(
            ".{file_name}.rollover.{}.{nonce}.tmp",
            std::process::id()
        ));

        // Create staging file exclusively (O_CREAT | O_EXCL, 0600) so we never
        // follow a symlink or expose a half-written journal at `next_path`.
        let staged = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_path)
            .context("create compacted revocation journal staging file")?;
        drop(staged);

        let mut published = false;
        let build = (|| -> Result<(File, Head, Vec<Record<T>>)> {
            let mut next_file = local_file::open_journal(&temp_path, false)?;
            next_file
                .try_lock()
                .context("compacted journal staging file already in use")?;
            let mut next_head = Head::default();
            let mut next_records = Vec::with_capacity(retained_payloads.len());
            for payload in retained_payloads {
                let sequence = next_head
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
                    previous_hash: next_head.hash.clone(),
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
                next_file
                    .write_all(&line)
                    .context("write compacted revocation journal record")?;
                next_head = Head {
                    sequence,
                    hash: Some(record.hash.clone()),
                };
                next_records.push(record);
            }
            next_file
                .sync_all()
                .context("sync compacted revocation journal")?;
            // Publish atomically without clobbering any existing file at `next_path`.
            // After this link exists the generation is durable. A later failure
            // must not delete it: recovery may already select that path.
            fs::hard_link(&temp_path, next_path).context("publish compacted revocation journal")?;
            published = true;
            fs::remove_file(&temp_path)
                .context("remove compacted revocation journal staging link")?;
            post_publish(next_path)?;
            Ok((next_file, next_head, next_records))
        })();

        match build {
            Ok((next_file, next_head, next_records)) => {
                let previous_head = std::mem::replace(&mut self.head, next_head);
                self.file = next_file;
                Ok((previous_head, next_records))
            }
            Err(error) => {
                if published {
                    self.failed = true;
                }
                drop(fs::remove_file(&temp_path));
                Err(error)
            }
        }
    }
}

pub(crate) fn replay<T: Serialize + DeserializeOwned>(
    file: &mut File,
    domain: &str,
    stream: &str,
    key: &PublicKey,
    limit: usize,
    visit: impl FnMut(Record<T>) -> Result<()>,
) -> Result<Head> {
    let verified = scan(file, domain, stream, key, limit, visit)?;
    ensure!(verified.torn_bytes == 0, "incomplete journal record");
    Ok(verified.head)
}

pub(crate) fn repair_torn_tail<T: Serialize + DeserializeOwned>(
    path: &Path,
    domain: &str,
    stream: &str,
    key: &PublicKey,
    limit: usize,
    checkpoint: &Head,
    mut visit: impl FnMut(Record<T>) -> Result<()>,
) -> Result<(Head, u64)> {
    require_ed25519(key)?;
    validate_id(stream)?;
    let empty_checkpoint = *checkpoint == Head::default();
    ensure!(
        empty_checkpoint || checkpoint.is_checkpoint(limit),
        "invalid retained journal checkpoint"
    );

    let mut file = local_file::open_journal(path, false)?;
    file.try_lock().context("journal already in use")?;
    let mut checkpoint_found = false;
    let verified = scan(&mut file, domain, stream, key, limit, |record| {
        checkpoint_found |= record.body.sequence == checkpoint.sequence
            && checkpoint.hash.as_ref() == Some(&record.hash);
        visit(record)
    })?;
    ensure!(
        checkpoint_found || (empty_checkpoint && verified.head == *checkpoint),
        "journal does not include the retained revocation checkpoint"
    );

    if verified.torn_bytes != 0 {
        file.set_len(verified.complete_bytes)
            .context("truncate the verified journal's incomplete final line")?;
    }
    // Sync even on a clean retry after a previous truncation failed to sync.
    file.sync_all()?;
    local_file::sync_parent(path)?;
    Ok((verified.head, verified.torn_bytes))
}

#[derive(Default)]
struct Scan {
    head: Head,
    complete_bytes: u64,
    torn_bytes: u64,
}

fn scan<T: Serialize + DeserializeOwned>(
    file: &mut File,
    domain: &str,
    stream: &str,
    key: &PublicKey,
    limit: usize,
    mut visit: impl FnMut(Record<T>) -> Result<()>,
) -> Result<Scan> {
    let mut reader = BufReader::new(file);
    let mut verified = Scan::default();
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
            verified.head.sequence < limit as u64,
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
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    use anyhow::bail;
    use tempfile::TempDir;

    use super::*;

    const TEST_DOMAIN: &str = "tatarusgate.revocation.test.v1";

    #[test]
    fn post_publication_rollover_failure_keeps_published_file_and_fences_old_writer() {
        let dir = TempDir::new().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).expect("chmod 0700");
        let gen0 = dir.path().join("gen0.ndjson");
        let gen1 = dir.path().join("gen1.ndjson");
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).expect("ed25519 key");
        let pub_key = key.public_key();

        let mut journal: Journal<String> =
            Journal::open(&gen0, TEST_DOMAIN, "cluster-a", key, 16, true, |_| Ok(()))
                .expect("open gen0");
        journal.append("first".to_owned()).expect("append first");
        journal.append("second".to_owned()).expect("append second");

        let err = journal
            .roll_over_into_with_post_publish(&gen1, vec!["second".to_owned()], |_| {
                bail!("simulated post-publication parent sync failure")
            })
            .expect_err("post-publication failure must return Err");
        assert!(
            err.to_string()
                .contains("simulated post-publication parent sync failure"),
            "unexpected error: {err:#}"
        );

        // The published generation must stay durable and replayable on disk.
        let mut published_file = local_file::open_journal(&gen1, false).expect("open gen1");
        let mut replayed = Vec::new();
        let head = replay(
            &mut published_file,
            TEST_DOMAIN,
            "cluster-a",
            &pub_key,
            16,
            |rec: Record<String>| {
                replayed.push(rec.body.payload);
                Ok(())
            },
        )
        .expect("replay published gen1");
        assert_eq!(head.sequence, 1);
        assert_eq!(replayed, vec!["second".to_owned()]);

        // The superseded writer must be fenced so it cannot accept divergent kills or sign proofs.
        let append_err = journal
            .append("divergent".to_owned())
            .expect_err("fenced writer must refuse append");
        assert!(
            append_err
                .to_string()
                .contains("journal requires operator recovery"),
            "unexpected append error: {append_err:#}"
        );
        let sign_err = journal
            .signing_key()
            .expect_err("fenced writer must refuse signing proofs");
        assert!(
            sign_err
                .to_string()
                .contains("journal requires operator recovery"),
            "unexpected signing_key error: {sign_err:#}"
        );
    }

    #[test]
    fn pre_publication_rollover_collision_leaves_old_writer_healthy() {
        let dir = TempDir::new().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).expect("chmod 0700");
        let gen0 = dir.path().join("gen0.ndjson");
        let existing = dir.path().join("existing.ndjson");
        fs::write(&existing, b"sentinel").expect("write sentinel");
        fs::set_permissions(&existing, Permissions::from_mode(0o600)).expect("chmod sentinel");

        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).expect("ed25519 key");
        let mut journal: Journal<String> =
            Journal::open(&gen0, TEST_DOMAIN, "cluster-a", key, 16, true, |_| Ok(()))
                .expect("open gen0");
        journal.append("first".to_owned()).expect("append first");

        assert!(
            journal
                .roll_over_into(&existing, vec!["first".to_owned()])
                .is_err()
        );
        assert_eq!(fs::read(&existing).expect("read sentinel"), b"sentinel");
        // Because publication did not happen, the original writer remains healthy.
        journal
            .append("still-writable".to_owned())
            .expect("old writer remains healthy on pre-publication refusal");
    }
}
