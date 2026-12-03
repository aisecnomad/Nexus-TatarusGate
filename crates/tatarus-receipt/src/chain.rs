//! Writing and verifying a node's signed, hash-chained receipt log.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tatarus_canon::{Limits, Object, Value, canonical_bytes, from_serde, parse};
use tatarus_crypto::{Ed25519PublicKey, Ed25519Signer, Sha256Digest, sha256};

use crate::ReceiptError;
use crate::body::{
    BODY_FIELDS, ENVELOPE_FIELDS, GENESIS_HASH, ReceiptFields, SCHEMA_VERSION, check_body,
};
use crate::merkle::MerkleFrontier;

/// Largest accepted receipt line. Receipts hold hashes and labels, never
/// payloads, so a larger line is malformed.
pub const MAX_RECEIPT_LINE_BYTES: usize = 64 * 1024;

const LINE_LIMITS: Limits = Limits {
    max_bytes: MAX_RECEIPT_LINE_BYTES,
    max_depth: 8,
};

/// One appended receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedReceipt {
    /// Sequence number in the node's chain.
    pub seq: u64,
    /// `sha256:` hash of the canonical body.
    pub receipt_hash: String,
    /// The JSONL line (canonical envelope plus `\n`).
    pub line: String,
}

/// Builds the canonical body object: the fields plus chain position.
pub(crate) fn body_object(
    fields: &ReceiptFields,
    seq: u64,
    prev_hash: &str,
) -> Result<Object, ReceiptError> {
    let json = serde_json::to_value(fields).map_err(|_| ReceiptError::Encoding)?;
    let Value::Object(mut body) = from_serde(&json).map_err(|_| ReceiptError::Encoding)? else {
        return Err(ReceiptError::Encoding);
    };
    let seq_number =
        tatarus_canon::Number::from_i64(i64::try_from(seq).map_err(|_| ReceiptError::Encoding)?)
            .map_err(|_| ReceiptError::Encoding)?;
    body.insert("schema_version", Value::from(SCHEMA_VERSION))
        .map_err(|_| ReceiptError::Encoding)?;
    body.insert("seq", Value::Number(seq_number))
        .map_err(|_| ReceiptError::Encoding)?;
    body.insert("prev_hash", Value::from(prev_hash))
        .map_err(|_| ReceiptError::Encoding)?;
    // The struct and the verifier's field table must agree; refusing here
    // means a drifted producer fails its own tests instead of shipping
    // receipts no verifier accepts.
    check_body(&body).map_err(ReceiptError::Malformed)?;
    Ok(body)
}

fn signing_message(schema: &str, canonical_body: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        schema
            .len()
            .saturating_add(1)
            .saturating_add(canonical_body.len()),
    );
    msg.extend_from_slice(schema.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(canonical_body);
    msg
}

/// Seals `body` into a signed envelope line.
pub(crate) fn seal(
    schema: &str,
    body: Object,
    signer: &Ed25519Signer,
) -> Result<(String, String), ReceiptError> {
    let canonical =
        canonical_bytes(&Value::Object(body.clone())).map_err(|_| ReceiptError::Encoding)?;
    let receipt_hash = sha256(&canonical).prefixed();
    let signature = STANDARD.encode(signer.sign(&signing_message(schema, &canonical)));
    let mut envelope = body;
    fn enc<E>(_: E) -> ReceiptError {
        ReceiptError::Encoding
    }
    envelope
        .insert("receipt_hash", Value::from(receipt_hash.as_str()))
        .map_err(enc)?;
    envelope
        .insert("signer_key_id", Value::from(signer.public_key().key_id()))
        .map_err(enc)?;
    envelope
        .insert("signature", Value::from(signature))
        .map_err(enc)?;
    let mut line = String::from_utf8(
        canonical_bytes(&Value::Object(envelope)).map_err(|_| ReceiptError::Encoding)?,
    )
    .map_err(|_| ReceiptError::Encoding)?;
    line.push('\n');
    if line.len() > MAX_RECEIPT_LINE_BYTES {
        return Err(ReceiptError::Malformed("receipt exceeds the line limit"));
    }
    Ok((receipt_hash, line))
}

/// Appends receipts to one node's chain. Every receipt is signed with the
/// node audit key; there is no unsigned mode.
#[derive(Debug)]
pub struct ChainWriter {
    signer: Ed25519Signer,
    next_seq: u64,
    last_hash: String,
    frontier: MerkleFrontier,
}

impl ChainWriter {
    /// Starts a new chain at genesis.
    #[must_use]
    pub fn new(signer: Ed25519Signer) -> Self {
        Self {
            signer,
            next_seq: 0,
            last_hash: GENESIS_HASH.to_owned(),
            frontier: MerkleFrontier::new(),
        }
    }

    /// Appends one receipt.
    ///
    /// # Errors
    /// [`ReceiptError`] if the fields cannot be encoded; nothing is appended.
    pub fn append(&mut self, fields: &ReceiptFields) -> Result<SignedReceipt, ReceiptError> {
        let body = body_object(fields, self.next_seq, &self.last_hash)?;
        let (receipt_hash, line) = seal(SCHEMA_VERSION, body, &self.signer)?;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.checked_add(1).ok_or(ReceiptError::Encoding)?;
        self.last_hash.clone_from(&receipt_hash);
        self.frontier.push(&receipt_hash);
        Ok(SignedReceipt {
            seq,
            receipt_hash,
            line,
        })
    }

    /// Number of receipts appended.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.next_seq
    }

    /// Whether nothing has been appended.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.next_seq == 0
    }

    /// Hash of the last receipt (genesis when empty).
    #[must_use]
    pub fn last_hash(&self) -> &str {
        &self.last_hash
    }

    /// Merkle root over every receipt appended.
    #[must_use]
    pub fn merkle_root(&self) -> Sha256Digest {
        self.frontier.root()
    }

    /// The node's audit public key.
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.signer.public_key()
    }

    pub(crate) fn signer(&self) -> &Ed25519Signer {
        &self.signer
    }
}

/// Trusted node audit keys, by key id (enrolled against node SVIDs).
#[derive(Debug, Clone, Default)]
pub struct KeyRing {
    keys: BTreeMap<String, Ed25519PublicKey>,
}

impl KeyRing {
    /// An empty ring: nothing verifies.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Trusts `key`.
    pub fn trust(&mut self, key: Ed25519PublicKey) {
        self.keys.insert(key.key_id(), key);
    }

    pub(crate) fn get(&self, key_id: &str) -> Option<&Ed25519PublicKey> {
        self.keys.get(key_id)
    }
}

/// Where a verified segment starts. A segment exported from the middle of a
/// chain names the sequence number and hash it continues from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainStart {
    /// Sequence number of the first receipt.
    pub seq: u64,
    /// `prev_hash` the first receipt must carry.
    pub prev_hash: String,
}

impl Default for ChainStart {
    fn default() -> Self {
        Self {
            seq: 0,
            prev_hash: GENESIS_HASH.to_owned(),
        }
    }
}

/// Result of verifying a chain segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// Receipts read.
    pub count: u64,
    /// First receipt hash.
    pub first_hash: Option<String>,
    /// Last receipt hash.
    pub last_hash: Option<String>,
    /// Merkle root over the segment's receipt hashes.
    pub merkle_root: Sha256Digest,
    /// Key ids that signed receipts in the segment.
    pub signers: BTreeSet<String>,
    /// Every problem found; empty means verified.
    pub errors: Vec<String>,
}

impl ChainReport {
    /// Whether every receipt verified.
    #[must_use]
    pub fn verified(&self) -> bool {
        self.errors.is_empty() && self.count > 0
    }
}

/// Verifies a JSONL segment of `tatarusgate/receipt/v1` receipts.
///
/// Checks, per line: strict JSON; exactly the v1 field set with the declared
/// types; schema id; consecutive sequence numbers; `prev_hash` linkage;
/// `receipt_hash` over the canonical body; a canonical base64 Ed25519
/// signature by a key in `ring`. Unsigned receipts are refused.
#[must_use]
pub fn verify_chain(jsonl: &str, ring: &KeyRing, start: &ChainStart) -> ChainReport {
    let mut errors = Vec::new();
    let mut hashes: Vec<String> = Vec::new();
    let mut signers = BTreeSet::new();
    let mut expected_seq = start.seq;
    let mut previous = start.prev_hash.clone();

    if !jsonl.is_empty() && !jsonl.ends_with('\n') {
        errors.push("final receipt line is missing its newline".to_owned());
    }
    for (index, line) in jsonl.lines().enumerate() {
        let at = format!("entry {index}");
        match verify_line(line, ring, SCHEMA_VERSION) {
            Err(e) => errors.push(format!("{at}: {e}")),
            Ok(v) => {
                if v.seq != expected_seq {
                    errors.push(format!("{at}: expected seq {expected_seq}, got {}", v.seq));
                }
                if v.prev_hash != previous {
                    errors.push(format!(
                        "{at}: prev_hash does not link to the previous receipt"
                    ));
                }
                signers.insert(v.signer_key_id);
                previous.clone_from(&v.receipt_hash);
                hashes.push(v.receipt_hash);
            }
        }
        expected_seq = expected_seq.saturating_add(1);
    }
    if hashes.is_empty() && errors.is_empty() {
        errors.push("receipt log is empty".to_owned());
    }
    ChainReport {
        count: u64::try_from(hashes.len()).unwrap_or(u64::MAX),
        first_hash: hashes.first().cloned(),
        last_hash: hashes.last().cloned(),
        merkle_root: crate::merkle::merkle_root(&hashes),
        signers,
        errors,
    }
}

pub(crate) struct VerifiedLine {
    pub(crate) seq: u64,
    pub(crate) prev_hash: String,
    pub(crate) receipt_hash: String,
    pub(crate) signer_key_id: String,
}

/// Verifies one envelope line in isolation (no chain position).
pub(crate) fn verify_line(
    line: &str,
    ring: &KeyRing,
    schema: &str,
) -> Result<VerifiedLine, &'static str> {
    let value = parse(line.as_bytes(), &LINE_LIMITS).map_err(|_| "malformed receipt JSON")?;
    let Value::Object(mut body) = value else {
        return Err("receipt is not an object");
    };
    let mut envelope = BTreeMap::new();
    for name in ENVELOPE_FIELDS {
        let field = body
            .remove(name)
            .ok_or("receipt field set is not the v1 set")?;
        envelope.insert(name, field);
    }
    if schema == SCHEMA_VERSION {
        check_body(&body)?;
    }
    if body.get("schema_version").and_then(Value::as_str) != Some(schema) {
        return Err("unexpected schema_version");
    }
    let canonical = canonical_bytes(&Value::Object(body.clone()))
        .map_err(|_| "body cannot be canonicalised")?;
    let computed = sha256(&canonical).prefixed();
    let claimed = envelope
        .get("receipt_hash")
        .and_then(Value::as_str)
        .ok_or("receipt_hash missing")?;
    if computed != claimed {
        return Err("receipt_hash does not match the body");
    }
    let key_id = envelope
        .get("signer_key_id")
        .and_then(Value::as_str)
        .ok_or("unsigned receipt")?;
    let signature = envelope
        .get("signature")
        .and_then(Value::as_str)
        .ok_or("unsigned receipt")?;
    let sig = STANDARD
        .decode(signature)
        .map_err(|_| "signature is not base64")?;
    if sig.len() != 64 || STANDARD.encode(&sig) != signature {
        return Err("signature encoding is not canonical");
    }
    let key = ring.get(key_id).ok_or("signer key is not trusted")?;
    key.verify(&signing_message(schema, &canonical), &sig)
        .map_err(|_| "signature does not verify")?;

    let seq = body
        .get("seq")
        .and_then(Value::as_number)
        .and_then(tatarus_canon::Number::as_i64)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or("seq is not a non-negative integer")?;
    let prev_hash = body
        .get("prev_hash")
        .and_then(Value::as_str)
        .ok_or("prev_hash missing")?
        .to_owned();
    Ok(VerifiedLine {
        seq,
        prev_hash,
        receipt_hash: computed,
        signer_key_id: key_id.to_owned(),
    })
}

/// Number of fields in a TatarusGate receipt body (for documentation/tests).
#[must_use]
pub fn body_field_count() -> usize {
    BODY_FIELDS.len()
}
