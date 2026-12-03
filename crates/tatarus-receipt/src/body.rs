//! The receipt body: one fixed field set, every field always present.
//!
//! A verifier refuses any receipt whose field set is not exactly
//! [`BODY_FIELDS`] (the discipline Nexus-Symbiote's `runtime-receipt/v1`
//! verifier applies), so a producer cannot smuggle an unhashed field past a
//! consumer and an old verifier never silently ignores a new field.

use std::collections::BTreeMap;

use serde::Serialize;
use tatarus_canon::{Object, Value};

/// Schema identifier of TatarusGate receipts. The signing message is this
/// string, a newline, then the canonical body — the Nexus-Symbiote
/// construction with a TatarusGate schema id.
pub const SCHEMA_VERSION: &str = "tatarusgate/receipt/v1";

/// `prev_hash` of the first receipt in a chain.
pub const GENESIS_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// What produced the receipt. Every decision and every security-relevant
/// side effect is receipted (spec: *Observability and audit*).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// A gate decision: allow, deny or hold.
    Decision,
    /// A delegation token or call handle was minted.
    TokenMint,
    /// A third-party credential was released at egress.
    VaultInjection,
    /// A revocation entry was applied.
    Revocation,
    /// A backend was quarantined.
    Quarantine,
    /// An administrative action.
    AdminAction,
    /// A high-impact call is about to be dispatched (written before sending).
    DispatchIntent,
    /// The outcome of a dispatched high-impact call.
    DispatchOutcome,
    /// A spool gap: receipts were lost between two sequence numbers.
    Gap,
}

/// Where the decision was enforced. Cooperative modes produce lower-assurance
/// receipts (spec: *Enforcement modes*).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    /// The gateway data plane (boundary).
    Gateway,
    /// A sidecar that meets the boundary conditions.
    BoundarySidecar,
    /// A sidecar that does not (cooperative).
    CooperativeSidecar,
    /// Framework middleware (cooperative).
    Middleware,
    /// Coding-agent tool hooks (cooperative).
    Hook,
}

impl EnforcementMode {
    /// Assurance level implied by the mode.
    #[must_use]
    pub fn assurance(self) -> Assurance {
        match self {
            Self::Gateway | Self::BoundarySidecar => Assurance::Standard,
            Self::CooperativeSidecar | Self::Middleware | Self::Hook => Assurance::Lower,
        }
    }
}

/// Receipt assurance level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Assurance {
    /// Produced at a boundary.
    Standard,
    /// Produced by a cooperative mode or offline profile.
    Lower,
}

/// How much inspection a request received.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectionDepth {
    /// Fast path and, where routed, deep path completed.
    Complete,
    /// Only the fast path ran (deep path not routed or missed its deadline).
    FastPathOnly,
    /// The item was shed under load (the tree was tainted).
    Shed,
    /// No inspection (route passes uninspected; tree tainted).
    Skipped,
}

/// The final state of a dispatched call (spec: *Request lifecycle*, outcomes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The backend accepted the call.
    Committed,
    /// The backend refused the call; reservations are released.
    Rejected,
    /// The request never left the node; the caller may retry.
    NotSent,
    /// Sent and no answer: never retried automatically.
    Unknown,
}

/// Approval mode recorded with an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Approver compared the page with the independent notice.
    Compare,
    /// Approver typed the keyed entry code.
    Entry,
}

/// Every field of a receipt body. Producers fill what applies; everything
/// else serialises as `null` (or an empty list), never absent.
///
/// No field holds argument values, prompts, outputs or secrets. Arguments
/// appear only as a keyed hash; restored reversible tokens only as a data
/// class and keyed hash.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ReceiptFields {
    /// RFC 3339 UTC time with milliseconds.
    pub time: String,
    /// Identity of the node that signs this chain.
    pub node_id: String,
    /// What produced the receipt.
    pub event: Event,
    /// Where it was enforced.
    pub enforcement_mode: EnforcementMode,
    /// Set from the enforcement mode, or lowered (offline profile).
    pub assurance: Assurance,
    /// Partition mode was declared when this was recorded.
    pub partition_mode: bool,
    /// Signed with a node-local fallback key (derived keys unavailable).
    pub fallback_key: bool,
    /// W3C trace id.
    pub trace_id: Option<String>,
    /// Delegation tree id.
    pub txn: Option<String>,
    /// Opaque subject.
    pub sub: Option<String>,
    /// Current actor (SPIFFE ID).
    pub actor: Option<String>,
    /// Full actor chain, outermost first.
    pub actor_chain: Vec<String>,
    /// Tenant namespace.
    pub tenant: Option<String>,
    /// Target audience / backend.
    pub target: Option<String>,
    /// Tool, model operation or A2A method.
    pub tool_name: Option<String>,
    /// Tool pin (`sha256:`), with scheme implied by the Registry entry.
    pub tool_pin: Option<String>,
    /// Registry entry version consulted.
    pub registry_entry_version: Option<u64>,
    /// AgentBOM digest of the target.
    pub agentbom_digest: Option<String>,
    /// Model and version for LLM routes.
    pub model: Option<String>,
    /// Keyed hash of the canonical arguments.
    pub arguments_hash: Option<String>,
    /// Epoch of the key that produced `arguments_hash`.
    pub arguments_key_epoch: Option<u64>,
    /// Data zones the tree has taken in (`Z1`..`Z3`).
    pub zones_taken_in: Vec<String>,
    /// Zone of each argument (argument name → zone).
    pub argument_zones: BTreeMap<String, String>,
    /// Policy bundle version used.
    pub bundle_version: Option<u64>,
    /// Rule that decided.
    pub deciding_rule: Option<String>,
    /// Fast-path verdict label.
    pub fast_path_verdict: Option<String>,
    /// Deep-path verdict label.
    pub deep_path_verdict: Option<String>,
    /// Inspection depth.
    pub inspection_depth: Option<InspectionDepth>,
    /// Provider-hosted tools involved.
    pub hosted_tools: Vec<String>,
    /// Decision label (`allow`, `deny`, `require_approval`, ...).
    pub decision: String,
    /// Reason code from the fixed list.
    pub reason: String,
    /// Gate that decided (1-8), when a gate decided.
    pub stage: Option<u8>,
    /// Approval ticket id.
    pub approval_ticket: Option<String>,
    /// Approval digest `H`.
    pub approval_digest: Option<String>,
    /// Approver identities.
    pub approvers: Vec<String>,
    /// Approval mode.
    pub approval_mode: Option<ApprovalMode>,
    /// Settled cost in USD, as a decimal string.
    pub cost_usd: Option<String>,
    /// Dispatch operation id.
    pub op_id: Option<String>,
    /// SHA-256 of the canonical request (dispatch intents only).
    pub request_digest: Option<String>,
    /// Idempotency key (dispatch intents only).
    pub idempotency_key: Option<String>,
    /// Revocation list sequence in force (dispatch intents).
    pub revocation_list_seq: Option<u64>,
    /// Outcome of a dispatched call.
    pub outcome: Option<Outcome>,
    /// Backend reference for a committed call.
    pub backend_ref: Option<String>,
    /// Lifetime at the provider of a brokered credential, in seconds.
    pub provider_credential_lifetime_secs: Option<u64>,
    /// Data class of a restored reversible token.
    pub restored_token_class: Option<String>,
    /// Keyed hash of a restored reversible token (never the value).
    pub restored_token_hash: Option<String>,
    /// For `gap` receipts: first and last missing sequence numbers.
    pub gap: Option<(u64, u64)>,
}

impl ReceiptFields {
    /// A decision receipt skeleton with every optional field empty.
    #[must_use]
    pub fn new(
        time: String,
        node_id: String,
        event: Event,
        mode: EnforcementMode,
        decision: &str,
        reason: &str,
    ) -> Self {
        Self {
            time,
            node_id,
            event,
            enforcement_mode: mode,
            assurance: mode.assurance(),
            partition_mode: false,
            fallback_key: false,
            trace_id: None,
            txn: None,
            sub: None,
            actor: None,
            actor_chain: Vec::new(),
            tenant: None,
            target: None,
            tool_name: None,
            tool_pin: None,
            registry_entry_version: None,
            agentbom_digest: None,
            model: None,
            arguments_hash: None,
            arguments_key_epoch: None,
            zones_taken_in: Vec::new(),
            argument_zones: BTreeMap::new(),
            bundle_version: None,
            deciding_rule: None,
            fast_path_verdict: None,
            deep_path_verdict: None,
            inspection_depth: None,
            hosted_tools: Vec::new(),
            decision: decision.to_owned(),
            reason: reason.to_owned(),
            stage: None,
            approval_ticket: None,
            approval_digest: None,
            approvers: Vec::new(),
            approval_mode: None,
            cost_usd: None,
            op_id: None,
            request_digest: None,
            idempotency_key: None,
            revocation_list_seq: None,
            outcome: None,
            backend_ref: None,
            provider_credential_lifetime_secs: None,
            restored_token_class: None,
            restored_token_hash: None,
            gap: None,
        }
    }
}

/// How a body field is typed on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldType {
    Str,
    OptStr,
    U64,
    OptU64,
    Bool,
    StrList,
    /// Object of string → string (argument zones).
    StrMap,
    /// `sha256:` digest.
    Digest,
    OptDigest,
    /// `[u64, u64]` or null.
    OptRange,
}

/// The exact body field set and wire types. `schema_version`, `seq` and
/// `prev_hash` are set by the chain writer.
pub(crate) const BODY_FIELDS: &[(&str, FieldType)] = &[
    ("schema_version", FieldType::Str),
    ("seq", FieldType::U64),
    ("prev_hash", FieldType::Digest),
    ("time", FieldType::Str),
    ("node_id", FieldType::Str),
    ("event", FieldType::Str),
    ("enforcement_mode", FieldType::Str),
    ("assurance", FieldType::Str),
    ("partition_mode", FieldType::Bool),
    ("fallback_key", FieldType::Bool),
    ("trace_id", FieldType::OptStr),
    ("txn", FieldType::OptStr),
    ("sub", FieldType::OptStr),
    ("actor", FieldType::OptStr),
    ("actor_chain", FieldType::StrList),
    ("tenant", FieldType::OptStr),
    ("target", FieldType::OptStr),
    ("tool_name", FieldType::OptStr),
    ("tool_pin", FieldType::OptDigest),
    ("registry_entry_version", FieldType::OptU64),
    ("agentbom_digest", FieldType::OptDigest),
    ("model", FieldType::OptStr),
    ("arguments_hash", FieldType::OptStr),
    ("arguments_key_epoch", FieldType::OptU64),
    ("zones_taken_in", FieldType::StrList),
    ("argument_zones", FieldType::StrMap),
    ("bundle_version", FieldType::OptU64),
    ("deciding_rule", FieldType::OptStr),
    ("fast_path_verdict", FieldType::OptStr),
    ("deep_path_verdict", FieldType::OptStr),
    ("inspection_depth", FieldType::OptStr),
    ("hosted_tools", FieldType::StrList),
    ("decision", FieldType::Str),
    ("reason", FieldType::Str),
    ("stage", FieldType::OptU64),
    ("approval_ticket", FieldType::OptStr),
    ("approval_digest", FieldType::OptDigest),
    ("approvers", FieldType::StrList),
    ("approval_mode", FieldType::OptStr),
    ("cost_usd", FieldType::OptStr),
    ("op_id", FieldType::OptStr),
    ("request_digest", FieldType::OptDigest),
    ("idempotency_key", FieldType::OptStr),
    ("revocation_list_seq", FieldType::OptU64),
    ("outcome", FieldType::OptStr),
    ("backend_ref", FieldType::OptStr),
    ("provider_credential_lifetime_secs", FieldType::OptU64),
    ("restored_token_class", FieldType::OptStr),
    ("restored_token_hash", FieldType::OptStr),
    ("gap", FieldType::OptRange),
];

/// Envelope fields outside the hashed body.
pub(crate) const ENVELOPE_FIELDS: [&str; 3] = ["receipt_hash", "signer_key_id", "signature"];

/// Checks that `body` has exactly [`BODY_FIELDS`] with the declared types.
pub(crate) fn check_body(body: &Object) -> Result<(), &'static str> {
    if body.len() != BODY_FIELDS.len() {
        return Err("receipt field set is not the v1 set");
    }
    for (name, ty) in BODY_FIELDS {
        let value = body
            .get(name)
            .ok_or("receipt field set is not the v1 set")?;
        if !type_ok(value, *ty) {
            return Err("receipt field has the wrong type");
        }
    }
    Ok(())
}

fn is_digest(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| tatarus_crypto::Sha256Digest::parse_prefixed(s).is_ok())
}

fn is_u64(v: &Value) -> bool {
    v.as_number()
        .and_then(tatarus_canon::Number::as_i64)
        .is_some_and(|n| n >= 0)
}

fn type_ok(v: &Value, ty: FieldType) -> bool {
    match ty {
        FieldType::Str => v.as_str().is_some_and(|s| !s.is_empty()),
        FieldType::OptStr => v.is_null() || v.as_str().is_some(),
        FieldType::U64 => is_u64(v),
        FieldType::OptU64 => v.is_null() || is_u64(v),
        FieldType::Bool => v.as_bool().is_some(),
        FieldType::StrList => v
            .as_array()
            .is_some_and(|a| a.iter().all(|x| x.as_str().is_some())),
        FieldType::StrMap => v
            .as_object()
            .is_some_and(|o| o.iter().all(|(_, x)| x.as_str().is_some())),
        FieldType::Digest => is_digest(v),
        FieldType::OptDigest => v.is_null() || is_digest(v),
        FieldType::OptRange => {
            v.is_null()
                || v.as_array()
                    .is_some_and(|a| a.len() == 2 && a.iter().all(is_u64))
        }
    }
}
