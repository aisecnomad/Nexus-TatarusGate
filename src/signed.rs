//! Canonical payload signing and verified, append-only local journals.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

pub(crate) const MAX_RECORD_BYTES: usize = 8 * 1024;
pub(crate) const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

pub(crate) fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(serde_json_canonicalizer::to_vec(value)?)
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn verify_signature(key: &VerifyingKey, data: &[u8], signature: &str) -> Result<()> {
    let mut bytes = [0; 64];
    hex::decode_to_slice(signature, &mut bytes).context("invalid signature encoding")?;
    key.verify_strict(data, &Signature::from_bytes(&bytes))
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

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    pub sequence: u64,
    pub hash: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record<T> {
    pub body: Body<T>,
    pub hash: String,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Body<T> {
    pub domain: String,
    pub stream: String,
    pub sequence: u64,
    pub previous_hash: Option<String>,
    pub payload: T,
}

impl<T: Serialize> Record<T> {
    pub(crate) fn verify_signed(
        &self,
        domain: &str,
        stream: &str,
        key: &VerifyingKey,
    ) -> Result<()> {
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
        key: &VerifyingKey,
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
        validate_id(stream)?;
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(create)
            .mode(0o600)
            .open(path)?;
        file.try_lock().context("journal already in use")?;
        // A durable record also needs a durable directory entry for a new file.
        file.sync_all()?;
        File::open(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
        let head = replay(
            &mut file,
            domain,
            stream,
            &key.verifying_key(),
            limit,
            visit,
        )?;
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
        ensure!(!self.failed, "journal requires operator recovery");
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
            signature: hex::encode(self.key.sign(&encoded).to_bytes()),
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
        self.head = Head {
            sequence,
            hash: Some(record.hash.clone()),
        };
        Ok(record)
    }

    pub(crate) fn head(&self) -> &Head {
        &self.head
    }

    pub(crate) fn signing_key(&self) -> Result<&SigningKey> {
        ensure!(!self.failed, "journal requires operator recovery");
        Ok(&self.key)
    }
}

pub(crate) fn replay<T: Serialize + DeserializeOwned>(
    file: &mut File,
    domain: &str,
    stream: &str,
    key: &VerifyingKey,
    limit: usize,
    mut visit: impl FnMut(Record<T>) -> Result<()>,
) -> Result<Head> {
    let mut reader = BufReader::new(file);
    let mut head = Head::default();
    let mut line = Vec::new();
    loop {
        line.clear();
        use std::io::Read;
        let size = (&mut reader)
            .take(MAX_RECORD_BYTES as u64)
            .read_until(b'\n', &mut line)?;
        if size == 0 {
            return Ok(head);
        }
        ensure!(
            line.pop() == Some(b'\n'),
            "incomplete or oversized journal record"
        );
        ensure!(head.sequence < limit as u64, "journal record limit reached");
        let record: Record<T> = serde_json::from_slice(&line)?;
        ensure!(canonical(&record)? == line, "noncanonical journal record");
        head.advance(&record, domain, stream, key)?;
        visit(record)?;
    }
}
