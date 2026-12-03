//! Projection to Nexus-Symbiote `runtime-receipt/v1`.
//!
//! The specification requires the receipt envelope to be "compatible with
//! nexus-symbiote/runtime-receipt/v1 (reference AgentBOM tool can verify chain
//! and assemble runtime BOM)". Symbiote's verifier accepts exactly its own 28
//! fields, while a TatarusGate receipt carries about fifty, so the native
//! chain cannot itself be a v1 chain. This module writes a second chain, one
//! v1 receipt per native receipt in the same order, signed with the same node
//! key under the v1 signing prefix. `tests/symbiote_interop.rs` verifies the
//! output with Symbiote's own verifier when it is installed.
//!
//! Field mapping (native → v1):
//!
//! | v1 field | value |
//! |---|---|
//! | `admitted` | `decision == "allow"` |
//! | `reason` | native reason, truncated to 128 characters |
//! | `time` | native time |
//! | `server_id`, `resource` | native `target` (empty string when none) |
//! | `tool_name` | native `tool_name`, else the event label |
//! | `action` | native event label (`decision`, `token_mint`, ...) |
//! | `request_digest` | native `request_digest` (dispatch intents only) |
//! | `tenant` | native `tenant` |
//! | `deployment_id` | native `node_id` |
//! | `workload_identity` | native `actor` |
//! | `snapshot_serial` | native `bundle_version` (the policy snapshot) |
//! | `approval_digest` | native `approval_digest` (`H`) |
//! | `approval_actor` | first native approver |
//! | others | `null` or `[]` |
//!
//! What the projection drops (zones, verdicts, op ids, cost, assurance level)
//! stays only in the native chain; consumers that need it read that chain.

use tatarus_canon::{Number, Object, Value};

use crate::ReceiptError;
use crate::body::{GENESIS_HASH, ReceiptFields};
use crate::chain::{ChainWriter, SignedReceipt, seal};

/// Symbiote's schema id and signing prefix.
pub const V1_SCHEMA: &str = "nexus-symbiote/runtime-receipt/v1";

/// Writes the v1 projection chain alongside a native chain.
#[derive(Debug, Clone)]
pub struct V1Projector {
    next_seq: u64,
    last_hash: String,
}

impl Default for V1Projector {
    fn default() -> Self {
        Self {
            next_seq: 0,
            last_hash: GENESIS_HASH.to_owned(),
        }
    }
}

fn opt_str(v: Option<&String>) -> Value {
    v.map_or(Value::Null, |s| Value::from(s.as_str()))
}

fn event_label(fields: &ReceiptFields) -> Result<String, ReceiptError> {
    match serde_json::to_value(fields.event).map_err(|_| ReceiptError::Encoding)? {
        serde_json::Value::String(s) => Ok(s),
        _ => Err(ReceiptError::Encoding),
    }
}

impl V1Projector {
    /// A projector starting at genesis.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends the v1 projection of `fields`, signed with `writer`'s key.
    ///
    /// # Errors
    /// [`ReceiptError`] when a value cannot be encoded.
    pub fn append(
        &mut self,
        fields: &ReceiptFields,
        writer: &ChainWriter,
    ) -> Result<SignedReceipt, ReceiptError> {
        fn enc<E>(_: E) -> ReceiptError {
            ReceiptError::Encoding
        }
        let label = event_label(fields)?;
        let mut reason: String = fields.reason.chars().take(128).collect();
        if reason.is_empty() {
            reason.push_str("unspecified");
        }
        let target = fields.target.clone().unwrap_or_default();
        let seq = Number::from_i64(i64::try_from(self.next_seq).map_err(enc)?).map_err(enc)?;
        let snapshot_serial = match fields.bundle_version {
            Some(v) => {
                Value::Number(Number::from_i64(i64::try_from(v).map_err(enc)?).map_err(enc)?)
            }
            None => Value::Null,
        };
        let pairs: Vec<(&str, Value)> = vec![
            ("schema_version", Value::from(V1_SCHEMA)),
            ("seq", Value::Number(seq)),
            ("prev_hash", Value::from(self.last_hash.as_str())),
            ("admitted", Value::Bool(fields.decision == "allow")),
            ("reason", Value::from(reason)),
            ("time", Value::from(fields.time.as_str())),
            ("server_id", Value::from(target.as_str())),
            (
                "tool_name",
                Value::from(fields.tool_name.clone().unwrap_or_else(|| label.clone())),
            ),
            ("action", Value::from(label)),
            ("resource", Value::from(target)),
            ("store_id", Value::Null),
            ("request_digest", opt_str(fields.request_digest.as_ref())),
            ("tenant", opt_str(fields.tenant.as_ref())),
            ("deployment_id", Value::from(fields.node_id.as_str())),
            ("agent_id", Value::Null),
            ("workload_identity", opt_str(fields.actor.as_ref())),
            ("trust_serial", Value::Null),
            ("trust_digest", Value::Null),
            ("snapshot_serial", snapshot_serial),
            ("snapshot_digest", Value::Null),
            ("approval_digest", opt_str(fields.approval_digest.as_ref())),
            ("approval_actor", opt_str(fields.approvers.first())),
            ("trust_signers", Value::Array(Vec::new())),
            ("snapshot_signers", Value::Array(Vec::new())),
            ("approval_signers", Value::Array(Vec::new())),
        ];
        let body = Object::from_pairs(pairs).map_err(|_| ReceiptError::Encoding)?;
        let (receipt_hash, line) = seal(V1_SCHEMA, body, writer.signer())?;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.checked_add(1).ok_or(ReceiptError::Encoding)?;
        self.last_hash.clone_from(&receipt_hash);
        Ok(SignedReceipt {
            seq,
            receipt_hash,
            line,
        })
    }
}
