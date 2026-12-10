//! Minimal local signed decision receipts. The production Receipt WAL is separate.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use tatarus_crypto::{HmacKey, PublicKey, Secret, SigningKey, hmac_sha256};
use zeroize::Zeroizing;

use crate::local_file;
pub use crate::signed::{Head, Record, TailRepair};
use crate::signed::{
    Journal, MAX_SAFE_INTEGER, Segment, name_missing_checkpoint, replay, require_ed25519,
    validate_id,
};

const DOMAIN: &str = "nexus-tatarusgate/local-decision-receipt/v1";
const MAX_RECEIPTS: usize = 100_000;

/// Decision recorded for one request.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// The decision forwards the request.
    Allow,
    /// The decision refuses the request.
    Deny,
    /// A dependency or freshness gate is unavailable.
    Unavailable,
    /// Additional evidence or approval is required.
    Hold,
}

/// The minimal application evidence signed by the local spool.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionReceipt {
    /// Decision time in Unix milliseconds.
    pub time_unix_ms: u64,
    /// Lowercase W3C trace identifier.
    pub trace_id: String,
    /// Identifier of the delegation transaction.
    pub txn: String,
    /// Registered target identifier.
    pub target: String,
    /// Outcome of the decision.
    pub decision: Decision,
    /// Stable reason identifier emitted by the deciding gate.
    pub reason_code: String,
    /// Optional keyed digest of the canonical arguments.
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
    let key = HmacKey::from_secret(&Secret::new(epoch_key));
    let mut message = Zeroizing::new(b"nexus-tatarusgate/receipt-arguments/v1\0".to_vec());
    message.extend_from_slice(canonical_arguments);
    hex::encode(hmac_sha256(&key, &message))
}

/// An exclusively locked local receipt journal.
pub struct Spool(Journal<DecisionReceipt>);

impl Spool {
    /// Open or create the spool for this node and verify its existing chain.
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
        let start = Head::default();
        let segment = Segment {
            domain: DOMAIN,
            stream: node,
            start: &start,
            limit: MAX_RECEIPTS,
        };
        // The journal looks for the checkpoint before it repairs the tail.
        let journal = Journal::open(
            path,
            &segment,
            key,
            checkpoint.is_none(),
            checkpoint,
            |record: Record<DecisionReceipt>| {
                record.body.payload.validate()?;
                if let Some(head) = checkpoint
                    && record.body.sequence == head.sequence
                {
                    ensure!(
                        head.hash.as_deref() == Some(record.hash.as_str()),
                        "receipt journal differs from retained checkpoint"
                    );
                }
                Ok(())
            },
        )
        .map_err(|error| {
            name_missing_checkpoint(
                error,
                "receipt journal does not include retained checkpoint",
            )
        })?;
        Ok(Self(journal))
    }

    /// What opening the spool did about bytes after its last newline, if
    /// anything: report it to the operator. See [`TailRepair`].
    #[must_use]
    pub fn tail_repair(&self) -> Option<TailRepair> {
        self.0.tail_repair()
    }

    /// Validate, sign and durably append a receipt.
    pub fn append(&mut self, receipt: DecisionReceipt) -> Result<Record<DecisionReceipt>> {
        receipt.validate()?;
        self.0.append(receipt)
    }
}

/// An externally retained head detects suffix removal. With no expected head,
/// verification only authenticates the records present in the file.
pub fn verify(path: &Path, node: &str, key: &PublicKey, expected: Option<&Head>) -> Result<Head> {
    validate_id(node)?;
    require_ed25519(key)?;
    let mut file = local_file::open_trusted_read(path)?;
    file.try_lock_shared().context("receipt spool is in use")?;
    let start = Head::default();
    let segment = Segment {
        domain: DOMAIN,
        stream: node,
        start: &start,
        limit: MAX_RECEIPTS,
    };
    let head = replay(
        &mut file,
        &segment,
        key,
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
