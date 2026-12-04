//! The approval digest `H` (spec: *Human approval*, "H = SHA-256(JCS RFC
//! 8785 of …)").
//!
//! `H` is computed over one canonical object with this fixed field set
//! (absent optional values are `null`, never omitted, so every subject has
//! exactly one spelling):
//!
//! | field                   | content                                                      |
//! |-------------------------|--------------------------------------------------------------|
//! | `schema`                | `"tatarusgate/approval-digest/v1"`                           |
//! | `tool`                  | tool name                                                    |
//! | `tool_pin`              | pinned definition digest, `sha256:…`                         |
//! | `arguments`             | final arguments, after inspection and redaction              |
//! | `idempotency_key`       | string, or `null` when the class does not require one        |
//! | `target`                | canonical target (audience) URI                              |
//! | `sub`                   | opaque user                                                  |
//! | `actor_chain`           | actor SPIFFE IDs, outermost first (order is meaningful)      |
//! | `txn`                   | delegation tree                                              |
//! | `policy_bundle_version` | bundle the hold came from                                    |
//! | `holding_rules`         | ids of every rule that held the call, sorted, de-duplicated  |
//! | `ticket_nonce`          | 32 random bytes, lowercase hex                               |
//! | `ticket_expires_at_ms`  | ticket expiry, Unix ms                                       |
//! | `preview_digest`        | `sha256:…` of the preview, or `null` when the class has none |
//!
//! Arguments are canonicalised with the rest, so their member order never
//! changes `H` while any change of value does. The Engine, Token Service and
//! Token Vault each recompute `H` from the stored request; none trusts a
//! digest it was handed.

use tatarus_canon::{Number, Object, Value, canonical_bytes};
use tatarus_crypto::{Sha256Digest, sha256};

use crate::ApprovalError;

const SCHEMA: &str = "tatarusgate/approval-digest/v1";
const REQUEST_KEY_SCHEMA: &str = "tatarusgate/approval-request-key/v1";

/// Everything an approval binds to.
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalSubject {
    /// Tool name as the Registry pins it.
    pub tool_name: String,
    /// Pinned definition digest (`rfc8785-jcs-v2`).
    pub tool_pin: Sha256Digest,
    /// Final arguments, after inspection and any redaction.
    pub arguments: Value,
    /// Idempotency key, where the action class requires one.
    pub idempotency_key: Option<String>,
    /// Target (the token audience).
    pub target: String,
    /// Opaque user.
    pub sub: String,
    /// Actor chain, outermost first.
    pub actor_chain: Vec<String>,
    /// Delegation tree.
    pub txn: String,
    /// Policy bundle version.
    pub policy_bundle_version: String,
    /// Rules that held the call.
    pub holding_rules: Vec<String>,
    /// Ticket nonce (fresh random per ticket).
    pub ticket_nonce: [u8; 32],
    /// Ticket expiry (Unix ms).
    pub ticket_expires_at_ms: u64,
    /// Preview digest, where the class needs a preview.
    pub preview_digest: Option<Sha256Digest>,
}

fn num(n: u64) -> Result<Value, ApprovalError> {
    i64::try_from(n)
        .ok()
        .and_then(|i| Number::from_i64(i).ok())
        .map(Value::Number)
        .ok_or(ApprovalError::Invalid("number out of range"))
}

fn digest_of(value: &Value) -> Result<Sha256Digest, ApprovalError> {
    canonical_bytes(value)
        .map(|bytes| sha256(&bytes))
        .map_err(|_| ApprovalError::Invalid("arguments nest too deeply"))
}

impl ApprovalSubject {
    fn validate(&self) -> Result<Vec<String>, ApprovalError> {
        for (field, value) in [
            ("tool name is empty", &self.tool_name),
            ("target is empty", &self.target),
            ("sub is empty", &self.sub),
            ("txn is empty", &self.txn),
            (
                "policy bundle version is empty",
                &self.policy_bundle_version,
            ),
        ] {
            if value.is_empty() {
                return Err(ApprovalError::Invalid(field));
            }
        }
        if self.actor_chain.is_empty() || self.actor_chain.iter().any(String::is_empty) {
            return Err(ApprovalError::Invalid("actor chain is empty"));
        }
        let mut rules = self.holding_rules.clone();
        rules.sort();
        rules.dedup();
        if rules.is_empty() || rules.iter().any(String::is_empty) {
            return Err(ApprovalError::Invalid(
                "an approval needs at least one holding rule",
            ));
        }
        Ok(rules)
    }

    fn common(&self, rules: Vec<String>) -> Result<Object, ApprovalError> {
        let strings = |items: &[String]| {
            Value::Array(items.iter().map(|s| Value::from(s.as_str())).collect())
        };
        Object::from_pairs([
            ("tool", Value::from(self.tool_name.as_str())),
            ("tool_pin", Value::from(self.tool_pin.prefixed())),
            ("arguments", self.arguments.clone()),
            ("idempotency_key", Value::from(self.idempotency_key.clone())),
            ("target", Value::from(self.target.as_str())),
            ("sub", Value::from(self.sub.as_str())),
            ("actor_chain", strings(&self.actor_chain)),
            ("holding_rules", strings(&rules)),
        ])
        .map_err(|_| ApprovalError::Invalid("duplicate field"))
    }

    /// The canonical subject object `H` is computed over.
    ///
    /// # Errors
    /// [`ApprovalError::Invalid`] for empty required fields, no holding rule,
    /// or an expiry beyond 2^53 − 1.
    pub fn to_value(&self) -> Result<Value, ApprovalError> {
        let rules = self.validate()?;
        let mut object = self.common(rules)?;
        let extra = [
            ("schema", Value::from(SCHEMA)),
            ("txn", Value::from(self.txn.as_str())),
            (
                "policy_bundle_version",
                Value::from(self.policy_bundle_version.as_str()),
            ),
            ("ticket_nonce", Value::from(hex_lower(&self.ticket_nonce))),
            ("ticket_expires_at_ms", num(self.ticket_expires_at_ms)?),
            (
                "preview_digest",
                Value::from(self.preview_digest.map(|d| d.prefixed())),
            ),
        ];
        for (k, v) in extra {
            object
                .insert(k, v)
                .map_err(|_| ApprovalError::Invalid("duplicate field"))?;
        }
        Ok(Value::Object(object))
    }

    /// `H`.
    ///
    /// # Errors
    /// As [`Self::to_value`].
    pub fn digest(&self) -> Result<Sha256Digest, ApprovalError> {
        digest_of(&self.to_value()?)
    }

    /// Identity of the *request* for duplicate suppression: the same as `H`
    /// without the ticket nonce and expiry, the tree, the bundle version and
    /// the preview. So the same user and agent chain asking for the same
    /// call again joins the pending ticket, or is refused within 15 minutes
    /// of a denial, even from a new tree.
    ///
    /// # Errors
    /// As [`Self::to_value`].
    pub fn request_key(&self) -> Result<Sha256Digest, ApprovalError> {
        let rules = self.validate()?;
        let mut object = self.common(rules)?;
        object
            .insert("schema", Value::from(REQUEST_KEY_SCHEMA))
            .map_err(|_| ApprovalError::Invalid("duplicate field"))?;
        digest_of(&Value::Object(object))
    }
}

/// SHA-256 over the canonical arguments without a string `idempotencyKey`:
/// the dispatch intent's `shape_digest`. The Engine records it with this
/// function and the Token Service compares it with the arguments stored on
/// the ticket, so the two computations cannot drift apart. A string key is
/// left out because the intent carries it as a field of its own. Any other
/// value stays in, because the intent would not carry it anywhere else.
///
/// # Errors
/// [`ApprovalError::Invalid`] when the arguments nest too deeply.
pub fn shape_digest(arguments: &Value) -> Result<Sha256Digest, ApprovalError> {
    let mut shape = arguments.clone();
    if let Value::Object(o) = &mut shape {
        if o.get("idempotencyKey").and_then(Value::as_str).is_some() {
            o.remove("idempotencyKey");
        }
    }
    digest_of(&shape)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            out.push(char::from(
                HEX.get(usize::from(nibble)).copied().unwrap_or(b'0'),
            ));
        }
    }
    out
}
