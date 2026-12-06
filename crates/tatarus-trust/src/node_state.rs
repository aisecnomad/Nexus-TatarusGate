//! Node-signed security state.
//!
//! Each enforcement node authenticates its own security state records with
//! an HMAC key derived from a master secret shared with the Token Service.
//! The derivation binds the node's SPIFFE identity and the key epoch, so
//! each node's key is distinct and can be rotated by advancing the epoch.
//!
//! # The restrictive/permissive rule
//!
//! State entries fall into two classes:
//!
//! * **Restrictive** entries — [`StateEntry::RaiseTaint`] and
//!   [`StateEntry::ConsumeBudget`] — are accepted from any enrolled node.
//!   A compromised node can raise taint and spend budget, but it cannot
//!   grant permission.
//! * **Permissive** entries — [`StateEntry::ClearTaint`] and
//!   [`StateEntry::ResetBudget`] — are accepted only from the Token
//!   Service. No other node can open a clean tree or restore a spent
//!   budget.
//!
//! This invariant is checked in [`verify_node_state`] and cannot be
//! bypassed: the function rejects a record from any other node that
//! contains a permissive entry, even when the HMAC is valid.
//!
//! # Sequence monotonicity
//!
//! Records carry a sequence number per (node, epoch). The first record in
//! an epoch is 1. [`verify_node_state`] requires the sequence to be above
//! a caller-supplied minimum, so a verifier that tracks the last accepted
//! sequence can reject replayed records.

use serde::{Deserialize, Serialize};
use tatarus_canon::Limits;
use tatarus_core::{SpiffeId, TaintFlags, UnixMillis};
use tatarus_crypto::mac::{hmac_sha256, verify_hmac_sha256, HmacKey};

use crate::payload::{canonical_value, PayloadError};

/// The largest canonical payload a verifier reads.
const MAX_PAYLOAD_BYTES: usize = 64 * 1024;

const LIMITS: Limits = Limits::new(MAX_PAYLOAD_BYTES, 32, 10_000);

/// Budget categories that node state records can consume or reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetKind {
    /// Delegation hops remaining in a tree.
    Hop,
    /// Total calls in a delegation tree.
    Call,
    /// High-impact calls requiring elevated approval.
    HighImpact,
}

impl BudgetKind {
    /// Every kind, for code that must cover all of them.
    pub const ALL: [Self; 3] = [Self::Hop, Self::Call, Self::HighImpact];
}

/// A single state change in a node state record.
///
/// Entries are either **restrictive** (any enrolled node may produce them)
/// or **permissive** (only the Token Service may produce them). See the
/// [module documentation](self) for the rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum StateEntry {
    /// Raises taint flags on a delegation tree. **Restrictive.**
    RaiseTaint {
        /// The flags to raise, joined with the tree's current flags.
        flags: TaintFlags,
    },
    /// Spends budget on a delegation tree. **Restrictive.**
    ConsumeBudget {
        /// Which budget.
        kind: BudgetKind,
        /// How much to subtract.
        amount: u64,
    },
    /// Clears all taint flags on a delegation tree. **Permissive.**
    ClearTaint,
    /// Resets a budget to a new limit. **Permissive.**
    ResetBudget {
        /// Which budget.
        kind: BudgetKind,
        /// The new limit.
        limit: u64,
    },
}

impl StateEntry {
    /// Whether this entry is permissive: only the Token Service may
    /// produce it.
    #[must_use]
    pub fn is_permissive(&self) -> bool {
        matches!(self, Self::ClearTaint | Self::ResetBudget { .. })
    }
}

/// The payload of a node state record, serialised as canonical JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeStatePayload {
    /// The SPIFFE identity of the node that produced this record.
    pub node_id: SpiffeId,
    /// The key epoch. A new epoch means a new derived HMAC key.
    pub epoch: u64,
    /// A sequence number, starting at 1, that increases by one for each
    /// record from this node in this epoch.
    pub sequence: u64,
    /// The node's authenticated time when the record was produced.
    pub timestamp: UnixMillis,
    /// The state changes in this record.
    pub entries: Vec<StateEntry>,
}

/// Why a node state record was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeStateError {
    /// The HMAC tag does not match the payload bytes.
    #[error("the authentication tag does not match")]
    BadTag,
    /// The payload is not valid canonical JSON.
    #[error(transparent)]
    Payload(#[from] PayloadError),
    /// The payload is not a valid [`NodeStatePayload`].
    #[error("the payload is not a valid node state record")]
    Decode(String),
    /// The sequence number is zero.
    #[error("sequence number is zero")]
    ZeroSequence,
    /// The sequence number is not above the verifier's minimum.
    #[error("sequence {got} is not above the minimum {min}")]
    SequenceNotMonotonic {
        /// The minimum expected.
        min: u64,
        /// The sequence in the record.
        got: u64,
    },
    /// A permissive entry was produced by a node that is not the Token
    /// Service.
    #[error("a permissive entry from {node_id}, not the Token Service")]
    PermissiveFromNonTokenService {
        /// The node that tried.
        node_id: SpiffeId,
    },
    /// The record has no entries.
    #[error("the record has no entries")]
    EmptyEntries,
    /// The canonical serialization failed.
    #[error("canonical serialization failed: {0}")]
    Serialize(String),
}

/// A node state record whose HMAC has been verified and whose entries
/// have been checked against the restrictive/permissive rule.
///
/// A value of this type exists only as the result of
/// [`verify_node_state`], so code that holds one cannot have skipped the
/// check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNodeState {
    node_id: SpiffeId,
    epoch: u64,
    sequence: u64,
    timestamp: UnixMillis,
    entries: Vec<StateEntry>,
}

impl VerifiedNodeState {
    /// The SPIFFE identity of the node that produced this record.
    #[must_use]
    pub fn node_id(&self) -> &SpiffeId {
        &self.node_id
    }

    /// The key epoch.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The sequence number within the epoch.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The node's authenticated time.
    #[must_use]
    pub fn timestamp(&self) -> &UnixMillis {
        &self.timestamp
    }

    /// The state changes.
    #[must_use]
    pub fn entries(&self) -> &[StateEntry] {
        &self.entries
    }

    /// Whether any entry in this record is permissive.
    #[must_use]
    pub fn has_permissive_entry(&self) -> bool {
        self.entries.iter().any(StateEntry::is_permissive)
    }
}

/// Authenticates a node state payload with the node's HMAC key.
///
/// Returns the canonical JSON bytes and the HMAC-SHA-256 tag. The caller
/// sends both over the wire; the verifier feeds the same bytes and tag
/// to [`verify_node_state`].
///
/// # Errors
/// Returns [`NodeStateError`] when the sequence is zero, the entries
/// list is empty, or the payload cannot be serialised to canonical JSON.
pub fn authenticate_node_state(
    key: &HmacKey,
    payload: &NodeStatePayload,
) -> Result<(Vec<u8>, [u8; 32]), NodeStateError> {
    if payload.sequence == 0 {
        return Err(NodeStateError::ZeroSequence);
    }
    if payload.entries.is_empty() {
        return Err(NodeStateError::EmptyEntries);
    }
    let bytes = tatarus_canon::canonical_bytes_of(payload)
        .map_err(|e| NodeStateError::Serialize(e.to_string()))?;
    let tag = hmac_sha256(key, &bytes);
    Ok((bytes, tag))
}

/// Verifies a node state record.
///
/// The check requires, in order:
///
/// 1. The HMAC tag matches the payload bytes under the given key.
/// 2. The payload is RFC 8785 canonical JSON that decodes to a
///    [`NodeStatePayload`].
/// 3. The sequence is positive and above `min_sequence`.
/// 4. The entries list is not empty.
/// 5. No permissive entry is present unless the payload's `node_id`
///    equals `token_service_id`.
///
/// # Errors
/// Returns [`NodeStateError`] when any check fails. A failed HMAC is
/// reported before the payload is parsed, so a forged record never
/// reaches the JSON parser.
pub fn verify_node_state(
    key: &HmacKey,
    payload_bytes: &[u8],
    tag: &[u8],
    token_service_id: &SpiffeId,
    min_sequence: u64,
) -> Result<VerifiedNodeState, NodeStateError> {
    if !verify_hmac_sha256(key, payload_bytes, tag) {
        return Err(NodeStateError::BadTag);
    }

    let _value = canonical_value(payload_bytes, &LIMITS)?;
    let payload: NodeStatePayload = tatarus_canon::from_value(&_value)
        .map_err(|e| NodeStateError::Decode(e.to_string()))?;

    if payload.sequence == 0 {
        return Err(NodeStateError::ZeroSequence);
    }
    if payload.sequence <= min_sequence {
        return Err(NodeStateError::SequenceNotMonotonic {
            min: min_sequence,
            got: payload.sequence,
        });
    }
    if payload.entries.is_empty() {
        return Err(NodeStateError::EmptyEntries);
    }
    if payload.node_id != *token_service_id
        && payload.entries.iter().any(StateEntry::is_permissive)
    {
        return Err(NodeStateError::PermissiveFromNonTokenService {
            node_id: payload.node_id,
        });
    }

    Ok(VerifiedNodeState {
        node_id: payload.node_id,
        epoch: payload.epoch,
        sequence: payload.sequence,
        timestamp: payload.timestamp,
        entries: payload.entries,
    })
}

#[cfg(test)]
mod tests {
    use tatarus_crypto::kdf::derive_node_hmac_key;

    use super::*;
    use crate::testkit::{spiffe, T0, HOUR};

    const MASTER: [u8; 32] = [0x42; 32];
    const EPOCH: u64 = 1;

    fn node_key(node_id: &str) -> HmacKey {
        derive_node_hmac_key(&MASTER, node_id, EPOCH).unwrap()
    }

    fn token_service() -> SpiffeId {
        spiffe("token-service")
    }

    fn gateway() -> SpiffeId {
        spiffe("gateway-0")
    }

    fn restrictive_payload(node_id: &SpiffeId, seq: u64) -> NodeStatePayload {
        NodeStatePayload {
            node_id: node_id.clone(),
            epoch: EPOCH,
            sequence: seq,
            timestamp: T0,
            entries: vec![StateEntry::RaiseTaint {
                flags: TaintFlags {
                    untrusted_content: true,
                    sensitive_data: false,
                },
            }],
        }
    }

    fn permissive_payload(seq: u64) -> NodeStatePayload {
        NodeStatePayload {
            node_id: token_service(),
            epoch: EPOCH,
            sequence: seq,
            timestamp: T0,
            entries: vec![StateEntry::ClearTaint],
        }
    }

    fn mixed_payload(node_id: &SpiffeId, seq: u64) -> NodeStatePayload {
        NodeStatePayload {
            node_id: node_id.clone(),
            epoch: EPOCH,
            sequence: seq,
            timestamp: T0,
            entries: vec![
                StateEntry::RaiseTaint {
                    flags: TaintFlags::ALL,
                },
                StateEntry::ClearTaint,
            ],
        }
    }

    fn budget_payload(node_id: &SpiffeId, seq: u64) -> NodeStatePayload {
        NodeStatePayload {
            node_id: node_id.clone(),
            epoch: EPOCH,
            sequence: seq,
            timestamp: T0,
            entries: vec![StateEntry::ConsumeBudget {
                kind: BudgetKind::Call,
                amount: 1,
            }],
        }
    }

    // — Signing and verification round-trip —

    #[test]
    fn restrictive_record_from_any_node_is_accepted() {
        let gw = gateway();
        let key = node_key(gw.as_str());
        let payload = restrictive_payload(&gw, 1);
        let (bytes, tag) = authenticate_node_state(&key, &payload).unwrap();
        let verified = verify_node_state(&key, &bytes, &tag, &token_service(), 0).unwrap();
        assert_eq!(verified.node_id(), &gw);
        assert_eq!(verified.epoch(), EPOCH);
        assert_eq!(verified.sequence(), 1);
        assert_eq!(verified.timestamp(), &T0);
        assert_eq!(verified.entries().len(), 1);
        assert!(!verified.has_permissive_entry());
    }

    #[test]
    fn permissive_record_from_token_service_is_accepted() {
        let ts = token_service();
        let key = node_key(ts.as_str());
        let payload = permissive_payload(1);
        let (bytes, tag) = authenticate_node_state(&key, &payload).unwrap();
        let verified = verify_node_state(&key, &bytes, &tag, &ts, 0).unwrap();
        assert!(verified.has_permissive_entry());
        assert_eq!(verified.entries(), &[StateEntry::ClearTaint]);
    }

    #[test]
    fn permissive_record_from_non_token_service_is_rejected() {
        let gw = gateway();
        let key = node_key(gw.as_str());
        let payload = mixed_payload(&gw, 1);
        let (bytes, tag) = authenticate_node_state(&key, &payload).unwrap();
        assert_eq!(
            verify_node_state(&key, &bytes, &tag, &token_service(), 0).unwrap_err(),
            NodeStateError::PermissiveFromNonTokenService {
                node_id: gw.clone(),
            },
        );
    }

    #[test]
    fn mixed_entries_from_token_service_are_accepted() {
        let ts = token_service();
        let key = node_key(ts.as_str());
        let payload = mixed_payload(&ts, 1);
        let (bytes, tag) = authenticate_node_state(&key, &payload).unwrap();
        let verified = verify_node_state(&key, &bytes, &tag, &ts, 0).unwrap();
        assert!(verified.has_permissive_entry());
        assert_eq!(verified.entries().len(), 2);
    }

    // — HMAC integrity —

    #[test]
    fn a_flipped_bit_in_the_payload_is_detected() {
        let gw = gateway();
        let key = node_key(gw.as_str());
        let (mut bytes, tag) =
            authenticate_node_state(&key, &restrictive_payload(&gw, 1)).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        assert_eq!(
            verify_node_state(&key, &bytes, &tag, &token_service(), 0).unwrap_err(),
            NodeStateError::BadTag,
        );
    }

    #[test]
    fn a_flipped_bit_in_the_tag_is_detected() {
        let gw = gateway();
        let key = node_key(gw.as_str());
        let (bytes, mut tag) =
            authenticate_node_state(&key, &restrictive_payload(&gw, 1)).unwrap();
        tag[0] ^= 1;
        assert_eq!(
            verify_node_state(&key, &bytes, &tag, &token_service(), 0).unwrap_err(),
            NodeStateError::BadTag,
        );
    }

    #[test]
    fn wrong_key_is_rejected() {
        let gw = gateway();
        let right_key = node_key(gw.as_str());
        let wrong_key = node_key("spiffe://eval.example/ns/tatarus-system/sa/other");
        let (bytes, tag) =
            authenticate_node_state(&right_key, &restrictive_payload(&gw, 1)).unwrap();
        assert_eq!(
            verify_node_state(&wrong_key, &bytes, &tag, &token_service(), 0).unwrap_err(),
            NodeStateError::BadTag,
        );
    }

    // — Sequence monotonicity —

    #[test]
    fn sequence_zero_is_refused_on_sign() {
        let gw = gateway();
        let key = node_key(gw.as_str());
        assert_eq!(
            authenticate_node_state(&key, &restrictive_payload(&gw, 0)).unwrap_err(),
            NodeStateError::ZeroSequence,
        );
    }

    #[test]
    fn sequence_below_minimum_is_refused() {
        let gw = gateway();
        let key = node_key(gw.as_str());
        let (bytes, tag) =
            authenticate_node_state(&key, &restrictive_payload(&gw, 5)).unwrap();
        assert_eq!(
            verify_node_state(&key, &bytes, &tag, &token_service(), 5).unwrap_err(),
            NodeStateError::SequenceNotMonotonic { min: 5, got: 5 },
        );
        assert_eq!(
            verify_node_state(&key, &bytes, &tag, &token_service(), 10).unwrap_err(),
            NodeStateError::SequenceNotMonotonic { min: 10, got: 5 },
        );
        assert!(verify_node_state(&key, &bytes, &tag, &token_service(), 4).is_ok());
    }

    #[test]
    fn monotonic_sequence_advances() {
        let gw = gateway();
        let key = node_key(gw.as_str());
        let mut min_seq = 0u64;
        for seq in 1..=5 {
            let payload = budget_payload(&gw, seq);
            let (bytes, tag) = authenticate_node_state(&key, &payload).unwrap();
            let verified =
                verify_node_state(&key, &bytes, &tag, &token_service(), min_seq).unwrap();
            assert_eq!(verified.sequence(), seq);
            min_seq = seq;
        }
    }

    // — Entry validation —

    #[test]
    fn empty_entries_refused_on_sign() {
        let gw = gateway();
        let key = node_key(gw.as_str());
        let payload = NodeStatePayload {
            node_id: gw,
            epoch: EPOCH,
            sequence: 1,
            timestamp: T0,
            entries: vec![],
        };
        assert_eq!(
            authenticate_node_state(&key, &payload).unwrap_err(),
            NodeStateError::EmptyEntries,
        );
    }

    #[test]
    fn reset_budget_is_permissive() {
        let gw = gateway();
        let key = node_key(gw.as_str());
        let payload = NodeStatePayload {
            node_id: gw.clone(),
            epoch: EPOCH,
            sequence: 1,
            timestamp: T0,
            entries: vec![StateEntry::ResetBudget {
                kind: BudgetKind::HighImpact,
                limit: 100,
            }],
        };
        let (bytes, tag) = authenticate_node_state(&key, &payload).unwrap();
        assert_eq!(
            verify_node_state(&key, &bytes, &tag, &token_service(), 0).unwrap_err(),
            NodeStateError::PermissiveFromNonTokenService { node_id: gw },
        );
    }

    #[test]
    fn consume_budget_is_restrictive() {
        let gw = gateway();
        let key = node_key(gw.as_str());
        let payload = budget_payload(&gw, 1);
        let (bytes, tag) = authenticate_node_state(&key, &payload).unwrap();
        let verified = verify_node_state(&key, &bytes, &tag, &token_service(), 0).unwrap();
        assert!(!verified.has_permissive_entry());
    }

    #[test]
    fn all_budget_kinds_are_covered() {
        assert_eq!(BudgetKind::ALL.len(), 3);
        for kind in BudgetKind::ALL {
            let entry = StateEntry::ConsumeBudget { kind, amount: 1 };
            assert!(!entry.is_permissive());
            let entry = StateEntry::ResetBudget { kind, limit: 10 };
            assert!(entry.is_permissive());
        }
    }

    // — Entry classification —

    #[test]
    fn permissive_classification_is_complete() {
        assert!(!StateEntry::RaiseTaint {
            flags: TaintFlags::ALL
        }
        .is_permissive());
        assert!(!StateEntry::ConsumeBudget {
            kind: BudgetKind::Hop,
            amount: 1,
        }
        .is_permissive());
        assert!(StateEntry::ClearTaint.is_permissive());
        assert!(StateEntry::ResetBudget {
            kind: BudgetKind::Hop,
            limit: 1,
        }
        .is_permissive());
    }

    // — Serialization round-trip —

    #[test]
    fn payload_survives_canonical_round_trip() {
        let gw = gateway();
        let payload = restrictive_payload(&gw, 1);
        let bytes = tatarus_canon::canonical_bytes_of(&payload).unwrap();
        let back: NodeStatePayload =
            tatarus_canon::from_value(&tatarus_canon::parse(&bytes, &LIMITS).unwrap()).unwrap();
        assert_eq!(payload, back);
    }

    #[test]
    fn all_entry_variants_round_trip() {
        let entries = vec![
            StateEntry::RaiseTaint {
                flags: TaintFlags {
                    untrusted_content: true,
                    sensitive_data: false,
                },
            },
            StateEntry::ConsumeBudget {
                kind: BudgetKind::HighImpact,
                amount: 42,
            },
            StateEntry::ClearTaint,
            StateEntry::ResetBudget {
                kind: BudgetKind::Call,
                limit: 1000,
            },
        ];
        let ts = token_service();
        let key = node_key(ts.as_str());
        let payload = NodeStatePayload {
            node_id: ts.clone(),
            epoch: EPOCH,
            sequence: 1,
            timestamp: T0.plus(HOUR),
            entries,
        };
        let (bytes, tag) = authenticate_node_state(&key, &payload).unwrap();
        let verified = verify_node_state(&key, &bytes, &tag, &ts, 0).unwrap();
        assert_eq!(verified.entries().len(), 4);
        assert!(verified.has_permissive_entry());
    }

    // — Non-canonical payloads —

    #[test]
    fn non_canonical_payload_is_rejected() {
        let gw = gateway();
        let key = node_key(gw.as_str());
        let payload = restrictive_payload(&gw, 1);
        let non_canonical = serde_json::to_vec_pretty(&payload).unwrap();
        let tag = hmac_sha256(&key, &non_canonical);
        let result = verify_node_state(&key, &non_canonical, &tag, &token_service(), 0);
        assert!(
            matches!(result, Err(NodeStateError::Payload(_))),
            "expected Payload error, got {result:?}",
        );
    }

    // — Key epoch separation —

    #[test]
    fn different_epochs_produce_different_keys() {
        let gw = gateway();
        let key_e1 = derive_node_hmac_key(&MASTER, gw.as_str(), 1).unwrap();
        let key_e2 = derive_node_hmac_key(&MASTER, gw.as_str(), 2).unwrap();
        let payload = restrictive_payload(&gw, 1);
        let (bytes, tag) = authenticate_node_state(&key_e1, &payload).unwrap();
        assert!(verify_node_state(&key_e1, &bytes, &tag, &token_service(), 0).is_ok());
        assert_eq!(
            verify_node_state(&key_e2, &bytes, &tag, &token_service(), 0).unwrap_err(),
            NodeStateError::BadTag,
        );
    }
}
