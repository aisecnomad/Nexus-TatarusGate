//! Canonical request binding digest `H` (`ADR 0012`, `APR-042..APR-054`).
//!
//! Every human approval binds to `H = SHA-256(JCS(subject))` over a fixed-schema
//! canonical JSON object (`tatarusgate/approval-subject/v1`). The Engine, the
//! Token Service, and the Token Vault each recompute `H` independently from
//! their own copy of the inputs and compare in constant time; none accepts
//! another component's `H` on trust.

use std::collections::BTreeSet;

use tatarus_canon::{
    Limits, Number, Object, Value, parse, to_canonical_bytes, to_canonical_string,
};
use tatarus_core::{
    BackendName, ResourceUri, RuleId, Sha256Digest, SpiffeId, Subject, ToolName, Txn, UnixMillis,
};
use tatarus_crypto::{frame_fields, sha256};

use crate::ApprovalError;
use crate::display::{MAX_DISPLAY_ARGUMENTS, MAX_DISPLAY_FIELD_CHARS};

/// Versioned schema tag inside the canonical JSON object hashed by `H`.
pub const APPROVAL_SUBJECT_SCHEMA: &str = "tatarusgate/approval-subject/v1";

/// Versioned schema tag for duplicate-suppression request identity (`request_key`).
pub const REQUEST_KEY_SCHEMA: &str = "tatarusgate/approval-request-key/v1";

/// Maximum actors permitted in a delegation actor chain inside `H`.
pub const MAX_ACTOR_CHAIN_LEN: usize = 32;

/// Maximum holding rules permitted on one ticket.
pub const MAX_HOLDING_RULES: usize = 32;

/// Maximum byte length of a policy version identifier or idempotency key in `H`.
pub const MAX_METADATA_STRING_BYTES: usize = 256;

/// Maximum total canonical JSON byte length for `ApprovalSubject::arguments` (`#92-M1`, `APR-026`).
pub const MAX_APPROVAL_ARGUMENTS_BYTES: usize = 16 * 1024;

/// Explicit binding of a read-only preview into `H` (`APR-050`, `APR-080`, `APR-083`, `APR-084`).
///
/// The absence of a preview is stated explicitly and never conflated with an
/// empty digest or a call that needed none (`APR-Q5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreviewBinding {
    /// A preview ran and produced `digest`; records whether the backend commits
    /// with optimistic concurrency against `X-Tatarus-Expected-Preview-Digest`.
    Digest {
        /// SHA-256 of the canonical preview output.
        digest: Sha256Digest,
        /// Whether the Registry entry declares backend commit-time enforcement.
        enforced_at_commit: bool,
    },
    /// The action class ordinarily uses previews, and the Registry entry
    /// explicitly declares `previewSupported: false`.
    NotSupported,
    /// The action class requires no preview.
    NotRequired,
}

impl PreviewBinding {
    fn to_value(self) -> Result<Value, ApprovalError> {
        let mut obj = Object::new();
        match self {
            Self::Digest {
                digest,
                enforced_at_commit,
            } => {
                insert(&mut obj, "mode", Value::from("digest"))?;
                insert(&mut obj, "digest", Value::from(digest.to_prefixed()))?;
                insert(
                    &mut obj,
                    "enforced_at_commit",
                    Value::Bool(enforced_at_commit),
                )?;
            }
            Self::NotSupported => {
                insert(&mut obj, "mode", Value::from("not_supported"))?;
            }
            Self::NotRequired => {
                insert(&mut obj, "mode", Value::from("not_required"))?;
            }
        }
        Ok(Value::Object(obj))
    }

    /// Returns the preview digest if one was captured.
    #[must_use]
    pub const fn digest(&self) -> Option<&Sha256Digest> {
        match self {
            Self::Digest { digest, .. } => Some(digest),
            Self::NotSupported | Self::NotRequired => None,
        }
    }
}

/// Complete set of inputs bound into `H = SHA-256(JCS(subject))` (`ADR 0012`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalSubject {
    /// Registered backend offering the tool.
    pub backend: BackendName,
    /// Registered tool name.
    pub tool: ToolName,
    /// Digest of the approved tool definition (`rfc8785-jcs-v2` pin).
    pub tool_pin: Sha256Digest,
    /// Final canonical arguments object after Gate 6 inspection and redaction.
    pub arguments: Value,
    /// Original idempotency key where the call carries or requires one.
    pub idempotency_key: Option<String>,
    /// Target resource URI (`aud`).
    pub target: ResourceUri,
    /// Originating principal (`sub`) of the delegation tree.
    pub sub: Subject,
    /// Ordered chain of verified workload actors from outermost to current caller.
    pub actor_chain: Vec<SpiffeId>,
    /// Delegation tree identifier (`txn`).
    pub txn: Txn,
    /// Combined version/digest string of the active platform floor and team bundle.
    pub policy_version: String,
    /// Non-empty set of rule identifiers holding this call for approval.
    pub holding_rules: BTreeSet<RuleId>,
    /// Fresh 256-bit ticket nonce chosen when the ticket is registered.
    pub ticket_nonce: [u8; 32],
    /// Ticket expiration timestamp (`UnixMillis`).
    pub expires_at: UnixMillis,
    /// Preview state bound into `H`.
    pub preview: PreviewBinding,
}

impl ApprovalSubject {
    fn validate(&self) -> Result<Value, ApprovalError> {
        if self.actor_chain.is_empty() || self.actor_chain.len() > MAX_ACTOR_CHAIN_LEN {
            return Err(ApprovalError::Invalid(
                "actor_chain must contain between 1 and 32 workloads",
            ));
        }
        if self.holding_rules.is_empty() || self.holding_rules.len() > MAX_HOLDING_RULES {
            return Err(ApprovalError::Invalid(
                "holding_rules must contain between 1 and 32 rules",
            ));
        }
        if self.policy_version.is_empty()
            || self.policy_version.len() > MAX_METADATA_STRING_BYTES
            || self.policy_version.chars().any(char::is_control)
        {
            return Err(ApprovalError::Invalid(
                "policy_version must be non-empty, bounded, and free of control characters",
            ));
        }
        if let Some(key) = &self.idempotency_key
            && (key.is_empty()
                || key.len() > MAX_METADATA_STRING_BYTES
                || key.chars().any(char::is_control))
        {
            return Err(ApprovalError::Invalid(
                "idempotency_key when present must be non-empty, bounded, and free of control characters",
            ));
        }
        if self.expires_at.as_millis() <= 0 {
            return Err(ApprovalError::Invalid("expires_at must be positive"));
        }
        // `arguments` must be a JSON object and its canonical encoding must
        // re-parse under `tatarus_canon::parse`, catching any programmatically
        // constructed float in `[2^53, 10^21)` that would fail strict re-parse.
        let Value::Object(arg_obj) = &self.arguments else {
            return Err(ApprovalError::Invalid("arguments must be a JSON object"));
        };
        if arg_obj.len() > MAX_DISPLAY_ARGUMENTS {
            return Err(ApprovalError::Invalid(
                "arguments exceed maximum displayable argument count",
            ));
        }
        let arg_bytes = to_canonical_bytes(&self.arguments);
        if arg_bytes.len() > MAX_APPROVAL_ARGUMENTS_BYTES {
            return Err(ApprovalError::Invalid(
                "canonical arguments exceed maximum approval payload size",
            ));
        }
        // WYSIWYS guard (`#92-M1`, `APR-026`): refuse any argument name or
        // canonical value that would be silently truncated on the signing page,
        // so an agent cannot hide consequential payload beyond the display cap.
        for (name, val) in arg_obj.iter() {
            if name.chars().count() > MAX_DISPLAY_FIELD_CHARS {
                return Err(ApprovalError::Invalid(
                    "argument name exceeds signing-page display limit",
                ));
            }
            if to_canonical_string(val).chars().count() > MAX_DISPLAY_FIELD_CHARS {
                return Err(ApprovalError::Invalid(
                    "argument value exceeds signing-page display limit",
                ));
            }
        }
        let reparsed = parse(&arg_bytes, &Limits::DEFAULT)
            .map_err(|_| ApprovalError::Invalid("arguments are not strict canonical JSON"))?;
        if reparsed != self.arguments {
            return Err(ApprovalError::Invalid(
                "arguments did not round-trip identically through strict canonical JSON",
            ));
        }
        Ok(reparsed)
    }

    fn common_object(&self, validated_args: Value) -> Result<Object, ApprovalError> {
        let mut obj = Object::new();
        insert(&mut obj, "backend", Value::from(self.backend.as_str()))?;
        insert(&mut obj, "tool", Value::from(self.tool.as_str()))?;
        insert(
            &mut obj,
            "tool_pin",
            Value::from(self.tool_pin.to_prefixed()),
        )?;
        insert(&mut obj, "arguments", validated_args)?;
        let idem = match &self.idempotency_key {
            Some(k) => Value::from(k.as_str()),
            None => Value::Null,
        };
        insert(&mut obj, "idempotency_key", idem)?;
        insert(&mut obj, "target", Value::from(self.target.as_str()))?;
        insert(&mut obj, "sub", Value::from(String::from(self.sub.clone())))?;
        let actors = Value::Array(
            self.actor_chain
                .iter()
                .map(|id| Value::from(id.as_str()))
                .collect(),
        );
        insert(&mut obj, "actor_chain", actors)?;
        let rules = Value::Array(
            self.holding_rules
                .iter()
                .map(|r| Value::from(r.as_str()))
                .collect(),
        );
        insert(&mut obj, "holding_rules", rules)?;
        Ok(obj)
    }

    /// Converts this subject into the exact canonical JSON [`Value`] hashed by `H`.
    ///
    /// # Errors
    /// Returns [`ApprovalError::Invalid`] if any field violates length, range,
    /// or strict canonical JSON round-trip constraints.
    pub fn to_value(&self) -> Result<Value, ApprovalError> {
        let validated_args = self.validate()?;
        let expires_num = Number::from_i64(self.expires_at.as_millis()).map_err(|_| {
            ApprovalError::Invalid("expires_at exceeds IEEE-754 safe integer range")
        })?;
        let mut obj = self.common_object(validated_args)?;
        insert(&mut obj, "schema", Value::from(APPROVAL_SUBJECT_SCHEMA))?;
        insert(&mut obj, "txn", Value::from(self.txn.as_str()))?;
        insert(
            &mut obj,
            "policy_version",
            Value::from(self.policy_version.as_str()),
        )?;
        insert(
            &mut obj,
            "ticket_nonce",
            Value::from(hex_lower(&self.ticket_nonce)),
        )?;
        insert(&mut obj, "expires_at_ms", Value::Number(expires_num))?;
        insert(&mut obj, "preview", self.preview.to_value()?)?;
        Ok(Value::Object(obj))
    }

    /// Computes `H = SHA-256(JCS(subject))` (`ADR 0012`).
    ///
    /// # Errors
    /// As [`ApprovalSubject::to_value`].
    pub fn digest(&self) -> Result<Sha256Digest, ApprovalError> {
        let canonical = to_canonical_bytes(&self.to_value()?);
        Ok(sha256(&canonical))
    }

    /// Computes the logical request identity for duplicate suppression and
    /// 15-minute denial memory (`APR-110`, `APR-111`).
    ///
    /// Omits `ticket_nonce`, `expires_at`, `txn`, `policy_version`, and
    /// `preview` under a distinct schema domain tag so `request_key` and `H`
    /// can never collide.
    ///
    /// # Errors
    /// As [`ApprovalSubject::to_value`].
    pub fn request_key(&self) -> Result<Sha256Digest, ApprovalError> {
        let validated_args = self.validate()?;
        let mut obj = self.common_object(validated_args)?;
        insert(&mut obj, "schema", Value::from(REQUEST_KEY_SCHEMA))?;
        let canonical = to_canonical_bytes(&Value::Object(obj));
        Ok(sha256(&canonical))
    }
}

/// Computes the argument shape digest (`SHA-256` over canonical JSON of
/// `arguments` with a string `"idempotencyKey"` member removed), matching
/// dispatch-intent shape verification.
///
/// Domain-separated from raw object digests via `"tatarusgate/argument-shape/v1"`.
///
/// # Errors
/// Returns [`ApprovalError::Invalid`] if `arguments` is not a strict canonical
/// JSON object.
pub fn shape_digest(arguments: &Value) -> Result<Sha256Digest, ApprovalError> {
    let Value::Object(map) = arguments else {
        return Err(ApprovalError::Invalid("arguments must be a JSON object"));
    };
    let mut cleaned = map.clone();
    if matches!(cleaned.get("idempotencyKey"), Some(Value::String(_))) {
        let _ = cleaned.remove("idempotencyKey");
    }
    let val = Value::Object(cleaned);
    let canonical = to_canonical_bytes(&val);
    let reparsed = parse(&canonical, &Limits::DEFAULT)
        .map_err(|_| ApprovalError::Invalid("arguments are not strict canonical JSON"))?;
    if reparsed != val {
        return Err(ApprovalError::Invalid(
            "arguments did not round-trip identically through strict canonical JSON",
        ));
    }
    Ok(sha256(&frame_fields(&[
        b"tatarusgate/argument-shape/v1",
        &canonical,
    ])))
}

fn insert(obj: &mut Object, key: &'static str, value: Value) -> Result<(), ApprovalError> {
    obj.insert(key, value)
        .map_err(|_| ApprovalError::Invalid("duplicate object field in approval subject"))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            let ch = HEX.get(usize::from(nibble)).copied().unwrap_or(b'0');
            out.push(char::from(ch));
        }
    }
    out
}
