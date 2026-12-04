//! Minimal local signed decision receipts. The production Receipt WAL is separate.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use ed25519_dalek::{SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::local_file;
pub use crate::signed::{Head, Record};
use crate::signed::{Journal, MAX_SAFE_INTEGER, replay, validate_id};

const DOMAIN: &str = "nexus-tatarusgate/local-decision-receipt/v1";
const MAX_RECEIPTS: usize = 100_000;

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
    Unavailable,
    Hold,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionReceipt {
    pub time_unix_ms: u64,
    pub trace_id: String,
    pub txn: String,
    pub target: String,
    pub decision: Decision,
    pub reason_code: String,
    pub arguments_hmac: Option<String>,
}

impl DecisionReceipt {
    fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_SAFE_INTEGER).contains(&self.time_unix_ms),
            "invalid receipt time"
        );
        validate_id(&self.txn)?;
        validate_id(&self.target)?;
        validate_id(&self.reason_code)?;
        ensure!(
            self.trace_id.len() == 32
                && self.trace_id.bytes().all(is_lower_hex)
                && self.trace_id.bytes().any(|b| b != b'0'),
            "invalid W3C trace ID"
        );
        if let Some(tag) = &self.arguments_hmac {
            ensure!(
                tag.len() == 64 && tag.bytes().all(is_lower_hex),
                "invalid argument HMAC"
            );
        }
        Ok(())
    }
}

fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// The trusted caller supplies the per-node, per-epoch key and canonical bytes.
pub fn arguments_hmac(epoch_key: &[u8; 32], canonical_arguments: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(epoch_key).expect("HMAC accepts a 32-byte key");
    mac.update(b"nexus-tatarusgate/receipt-arguments/v1\0");
    mac.update(canonical_arguments);
    hex::encode(mac.finalize().into_bytes())
}

pub struct Spool(Journal<DecisionReceipt>);

impl Spool {
    pub fn open(path: &Path, node: &str, key: SigningKey) -> Result<Self> {
        Self::open_with_checkpoint(path, node, key, None)
    }

    /// Open a writer only if its journal contains the independently retained checkpoint.
    /// The writer verifies every record after the checkpoint before it can append.
    pub fn open_with_checkpoint(
        path: &Path,
        node: &str,
        key: SigningKey,
        checkpoint: Option<&Head>,
    ) -> Result<Self> {
        if let Some(head) = checkpoint {
            ensure!(
                head.is_checkpoint(MAX_RECEIPTS),
                "invalid receipt checkpoint"
            );
        }
        let mut checkpoint_found = checkpoint.is_none();
        let journal = Journal::open(
            path,
            DOMAIN,
            node,
            key,
            MAX_RECEIPTS,
            checkpoint.is_none(),
            |record: Record<DecisionReceipt>| {
                record.body.payload.validate()?;
                if let Some(head) = checkpoint
                    && record.body.sequence == head.sequence
                {
                    ensure!(
                        head.hash.as_deref() == Some(record.hash.as_str()),
                        "receipt journal differs from retained checkpoint"
                    );
                    checkpoint_found = true;
                }
                Ok(())
            },
        )?;
        ensure!(
            checkpoint_found,
            "receipt journal does not include retained checkpoint"
        );
        Ok(Self(journal))
    }

    pub fn append(&mut self, receipt: DecisionReceipt) -> Result<Record<DecisionReceipt>> {
        receipt.validate()?;
        self.0.append(receipt)
    }
}

/// An externally retained head detects suffix removal. With no expected head,
/// verification only authenticates the records present in the file.
pub fn verify(
    path: &Path,
    node: &str,
    key: &VerifyingKey,
    expected: Option<&Head>,
) -> Result<Head> {
    validate_id(node)?;
    ensure!(!key.is_weak(), "weak receipt verification key");
    let mut file = local_file::open_read(path)?;
    file.try_lock_shared().context("receipt spool is in use")?;
    let head = replay(
        &mut file,
        DOMAIN,
        node,
        key,
        MAX_RECEIPTS,
        |record: Record<DecisionReceipt>| record.body.payload.validate(),
    )?;
    if let Some(expected) = expected {
        ensure!(
            expected == &head,
            "verified head does not match retained checkpoint"
        );
    }
    Ok(head)
}
