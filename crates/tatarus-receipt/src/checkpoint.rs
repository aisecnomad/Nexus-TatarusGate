//! Signed Merkle checkpoints. A node signs one every 10 seconds; the Audit
//! Ledger verifies and countersigns it. Until a checkpoint has left the node,
//! a compromised node could rewrite its own recent standard receipts; this is
//! the bounded tamper window the specification states (≤ 10 s while
//! checkpoints are on time).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tatarus_canon::{Limits, Number, Object, Value, canonical_bytes, parse};
use tatarus_crypto::Sha256Digest;

use crate::ReceiptError;
use crate::chain::{ChainReport, ChainWriter, KeyRing};

/// Checkpoint schema id; also the signing-message prefix.
pub const CHECKPOINT_SCHEMA: &str = "tatarusgate/checkpoint/v1";

/// Interval between checkpoints, in milliseconds.
pub const CHECKPOINT_INTERVAL_MS: u64 = 10_000;

/// A verified checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// Node whose chain this commits to.
    pub node_id: String,
    /// Number of receipts covered.
    pub tree_size: u64,
    /// Merkle root over those receipts.
    pub root: Sha256Digest,
    /// Hash of the last receipt covered.
    pub last_receipt_hash: String,
    /// RFC 3339 time.
    pub time: String,
    /// Key id that signed it.
    pub signer_key_id: String,
}

fn body(
    node_id: &str,
    tree_size: u64,
    root: &Sha256Digest,
    last: &str,
    time: &str,
) -> Result<Object, ReceiptError> {
    let size = Number::from_i64(i64::try_from(tree_size).map_err(|_| ReceiptError::Encoding)?)
        .map_err(|_| ReceiptError::Encoding)?;
    Object::new()
        .with("schema_version", CHECKPOINT_SCHEMA)
        .and_then(|o| o.with("node_id", node_id))
        .and_then(|o| o.with("tree_size", Value::Number(size)))
        .and_then(|o| o.with("root", root.prefixed()))
        .and_then(|o| o.with("last_receipt_hash", last))
        .and_then(|o| o.with("time", time))
        .map_err(|_| ReceiptError::Encoding)
}

fn message(canonical: &[u8]) -> Vec<u8> {
    let mut m = CHECKPOINT_SCHEMA.as_bytes().to_vec();
    m.push(b'\n');
    m.extend_from_slice(canonical);
    m
}

/// Signs a checkpoint over everything `writer` has appended.
///
/// # Errors
/// [`ReceiptError::Encoding`].
pub fn sign_checkpoint(
    writer: &ChainWriter,
    node_id: &str,
    time: &str,
) -> Result<String, ReceiptError> {
    let b = body(
        node_id,
        writer.len(),
        &writer.merkle_root(),
        writer.last_hash(),
        time,
    )?;
    let canonical =
        canonical_bytes(&Value::Object(b.clone())).map_err(|_| ReceiptError::Encoding)?;
    let signature = STANDARD.encode(writer.signer().sign(&message(&canonical)));
    let envelope = b
        .with("signer_key_id", writer.public_key().key_id())
        .and_then(|o| o.with("signature", signature))
        .map_err(|_| ReceiptError::Encoding)?;
    String::from_utf8(
        canonical_bytes(&Value::Object(envelope)).map_err(|_| ReceiptError::Encoding)?,
    )
    .map_err(|_| ReceiptError::Encoding)
}

/// Verifies a checkpoint's signature and shape.
///
/// # Errors
/// [`ReceiptError::Malformed`] or [`ReceiptError::BadSignature`].
pub fn verify_checkpoint(text: &str, ring: &KeyRing) -> Result<Checkpoint, ReceiptError> {
    let malformed = ReceiptError::Malformed("malformed checkpoint");
    let Value::Object(mut obj) =
        parse(text.as_bytes(), &Limits::CONTROL).map_err(|_| malformed.clone())?
    else {
        return Err(malformed);
    };
    let key_id = take_str(&mut obj, "signer_key_id")?;
    let signature = take_str(&mut obj, "signature")?;
    if obj.len() != 6
        || obj.get("schema_version").and_then(Value::as_str) != Some(CHECKPOINT_SCHEMA)
    {
        return Err(ReceiptError::Malformed(
            "checkpoint field set is not the v1 set",
        ));
    }
    let canonical =
        canonical_bytes(&Value::Object(obj.clone())).map_err(|_| ReceiptError::Encoding)?;
    let sig = STANDARD
        .decode(&signature)
        .map_err(|_| ReceiptError::BadSignature)?;
    let key = ring.get(&key_id).ok_or(ReceiptError::BadSignature)?;
    key.verify(&message(&canonical), &sig)
        .map_err(|_| ReceiptError::BadSignature)?;

    let get = |k: &str| {
        obj.get(k)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(ReceiptError::Malformed("checkpoint field missing"))
    };
    let tree_size = obj
        .get("tree_size")
        .and_then(Value::as_number)
        .and_then(Number::as_i64)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or(ReceiptError::Malformed("tree_size"))?;
    let root =
        Sha256Digest::parse_prefixed(&get("root")?).map_err(|_| ReceiptError::Malformed("root"))?;
    Ok(Checkpoint {
        node_id: get("node_id")?,
        tree_size,
        root,
        last_receipt_hash: get("last_receipt_hash")?,
        time: get("time")?,
        signer_key_id: key_id,
    })
}

fn take_str(obj: &mut Object, key: &str) -> Result<String, ReceiptError> {
    match obj.remove(key) {
        Some(Value::String(s)) => Ok(s),
        _ => Err(ReceiptError::Malformed("checkpoint field missing")),
    }
}

/// Whether a verified chain segment (from genesis) matches a checkpoint.
#[must_use]
pub fn chain_matches_checkpoint(report: &ChainReport, checkpoint: &Checkpoint) -> bool {
    report.verified()
        && report.count == checkpoint.tree_size
        && report.merkle_root == checkpoint.root
        && report.last_hash.as_deref() == Some(checkpoint.last_receipt_hash.as_str())
        && report.signers.contains(&checkpoint.signer_key_id)
}
