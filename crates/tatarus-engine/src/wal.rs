//! An in-process audit WAL over a signed receipt chain. Production nodes
//! write to a durable WAL; this one keeps the JSONL in memory and is used by
//! tests, `tatarusctl` demos and single-process deployments that ship the
//! lines elsewhere.

use tatarus_crypto::Ed25519Signer;
use tatarus_receipt::{ChainWriter, ReceiptFields};

use crate::ports::{AuditWal, WalUnavailable};

/// Signed, hash-chained receipts held in memory.
#[derive(Debug)]
pub struct ChainWal {
    writer: ChainWriter,
    lines: Vec<String>,
    available: bool,
}

impl ChainWal {
    /// A WAL signing with the node's audit key.
    #[must_use]
    pub fn new(signer: Ed25519Signer) -> Self {
        Self {
            writer: ChainWriter::new(signer),
            lines: Vec::new(),
            available: true,
        }
    }

    /// Simulates the WAL going down or coming back.
    pub fn set_available(&mut self, available: bool) {
        self.available = available;
    }

    /// The chain as JSONL.
    #[must_use]
    pub fn jsonl(&self) -> String {
        self.lines.concat()
    }

    /// The chain writer (public key, Merkle root).
    #[must_use]
    pub fn writer(&self) -> &ChainWriter {
        &self.writer
    }
}

impl AuditWal for ChainWal {
    fn append(&mut self, fields: &ReceiptFields) -> Result<String, WalUnavailable> {
        if !self.available {
            return Err(WalUnavailable);
        }
        let signed = self.writer.append(fields).map_err(|_| WalUnavailable)?;
        self.lines.push(signed.line);
        Ok(signed.receipt_hash)
    }
}
