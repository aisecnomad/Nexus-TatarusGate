//! Dispatch intents, outcomes and the "no record, no action" rules for
//! high-impact calls (spec: *Request lifecycle*, gate 7, outcomes, resolving
//! unknown outcomes, reconciliation).
//!
//! Order at gate 7 for a high-impact call: the intent is written to the
//! Receipt WAL synchronously *before* the request leaves the node; the outcome
//! is written after. A call whose intent could not be written is not sent
//! (HTTP 503) and its intent, if any, closes as `not_sent`.

use std::collections::BTreeMap;

use crate::body::{EnforcementMode, Event, Outcome, ReceiptFields};

/// A durable record that a high-impact call is about to be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchIntent {
    /// Operation id; the mint log and receipts carry the same id.
    pub op_id: String,
    /// Delegation tree.
    pub txn: String,
    /// Target audience / backend.
    pub target: String,
    /// Tool name.
    pub tool_name: String,
    /// Tool pin in force.
    pub tool_pin: String,
    /// SHA-256 of the canonical request that will be forwarded.
    pub request_digest: String,
    /// SHA-256 of the canonical request with the idempotency key removed;
    /// detects a retry that differs only in its idempotency key.
    pub shape_digest: String,
    /// Idempotency key, when the tool requires one.
    pub idempotency_key: Option<String>,
    /// Registry entry version consulted.
    pub registry_entry_version: u64,
    /// Policy bundle version used.
    pub bundle_version: u64,
    /// Revocation list sequence in force.
    pub revocation_list_seq: u64,
    /// Call deadline, unix milliseconds.
    pub deadline_ms: u64,
}

impl DispatchIntent {
    /// The receipt that records this intent in the WAL.
    #[must_use]
    pub fn receipt_fields(
        &self,
        time: String,
        node_id: String,
        mode: EnforcementMode,
    ) -> ReceiptFields {
        let mut f = ReceiptFields::new(
            time,
            node_id,
            Event::DispatchIntent,
            mode,
            "dispatch",
            "dispatch_intent",
        );
        f.stage = Some(7);
        f.txn = Some(self.txn.clone());
        f.target = Some(self.target.clone());
        f.tool_name = Some(self.tool_name.clone());
        f.tool_pin = Some(self.tool_pin.clone());
        f.op_id = Some(self.op_id.clone());
        f.request_digest = Some(self.request_digest.clone());
        f.idempotency_key.clone_from(&self.idempotency_key);
        f.registry_entry_version = Some(self.registry_entry_version);
        f.bundle_version = Some(self.bundle_version);
        f.revocation_list_seq = Some(self.revocation_list_seq);
        f
    }
}

/// How an `unknown` outcome may be resolved, in order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// Resend with the same idempotency key (Registry marks the tool
    /// idempotent). Same request digest, so a prior approval still holds.
    Resend,
    /// Ask the backend through the tool's registered status tool.
    StatusTool,
    /// A person decides; the decision is recorded against the op id.
    Person,
}

/// Why a new high-impact mint is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MintHold {
    /// An operation toward this target in this tree has an unknown outcome
    /// past its deadline: no further high-impact token toward the target.
    UnresolvedUnknown {
        /// The open operation.
        op_id: String,
    },
    /// Before the deadline, the same tool and target with a request that
    /// differs only in its idempotency key: answer `outcome_unknown` with the
    /// open op id instead of minting a duplicate.
    PossibleDuplicate {
        /// The open operation.
        op_id: String,
    },
}

#[derive(Debug, Clone)]
struct OpenOp {
    intent: DispatchIntent,
    outcome: Option<Outcome>,
}

/// Open high-impact operations, as the Token Service tracks them in the txn
/// record (spec: "Token Service keeps high-impact mint open in txn record
/// until outcome reported").
#[derive(Debug, Clone, Default)]
pub struct OpenOperations {
    ops: BTreeMap<String, OpenOp>,
}

/// Errors closing an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseError {
    /// No such operation.
    UnknownOp,
    /// Already closed with a final outcome; outcomes never change.
    AlreadyClosed,
}

impl OpenOperations {
    /// Empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an intent once it is durable in the WAL.
    pub fn open(&mut self, intent: DispatchIntent) {
        self.ops.insert(
            intent.op_id.clone(),
            OpenOp {
                intent,
                outcome: None,
            },
        );
    }

    /// Records an outcome. `committed`, `rejected` and `not_sent` close the
    /// operation; `unknown` keeps it open until resolved, and a later
    /// resolution replaces `unknown` with the resolved outcome.
    ///
    /// # Errors
    /// [`CloseError`].
    pub fn record(&mut self, op_id: &str, outcome: Outcome) -> Result<(), CloseError> {
        let op = self.ops.get_mut(op_id).ok_or(CloseError::UnknownOp)?;
        match op.outcome {
            None | Some(Outcome::Unknown) => {
                if outcome == Outcome::Unknown {
                    op.outcome = Some(Outcome::Unknown);
                } else {
                    self.ops.remove(op_id);
                }
                Ok(())
            }
            Some(_) => Err(CloseError::AlreadyClosed),
        }
    }

    /// Whether a new high-impact mint in `txn` toward `target` for `tool`,
    /// whose request has `shape_digest`, may proceed at `now_ms`.
    /// `for_op` names an operation being resent or status-checked; those
    /// mints are allowed for their own operation.
    ///
    /// # Errors
    /// [`MintHold`].
    pub fn check_mint(
        &self,
        txn: &str,
        target: &str,
        tool: &str,
        shape_digest: &str,
        for_op: Option<&str>,
        now_ms: u64,
    ) -> Result<(), MintHold> {
        for (op_id, op) in &self.ops {
            let i = &op.intent;
            if i.txn != txn || i.target != target || for_op == Some(op_id.as_str()) {
                continue;
            }
            if now_ms > i.deadline_ms {
                // Open past the deadline: either answered `unknown` or never
                // answered at all. Both stop further high-impact mints here.
                return Err(MintHold::UnresolvedUnknown {
                    op_id: op_id.clone(),
                });
            }
            if i.tool_name == tool && i.shape_digest == shape_digest {
                return Err(MintHold::PossibleDuplicate {
                    op_id: op_id.clone(),
                });
            }
        }
        Ok(())
    }

    /// Resolution paths available for an unknown outcome.
    #[must_use]
    pub fn resolutions(registry_idempotent: bool, has_status_tool: bool) -> Vec<Resolution> {
        let mut out = Vec::new();
        if registry_idempotent {
            out.push(Resolution::Resend);
        }
        if has_status_tool {
            out.push(Resolution::StatusTool);
        }
        out.push(Resolution::Person);
        out
    }
}

/// Grace period after a call deadline before an intent without an outcome is
/// reported (the specification proposes 5 minutes).
pub const RECONCILE_GRACE_MS: u64 = 5 * 60 * 1000;

/// A minted token or call handle from the Token Service mint log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintRecord {
    /// Token id.
    pub jti: String,
    /// Operation id the mint was for, if high-impact.
    pub op_id: Option<String>,
}

/// A reconciliation finding for the Audit Ledger to alert on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// An intent with no outcome after deadline + grace.
    IntentWithoutOutcome {
        /// Operation id.
        op_id: String,
    },
    /// An outcome whose intent was never recorded.
    OutcomeWithoutIntent {
        /// Operation id.
        op_id: String,
    },
    /// A high-impact token minted for an operation with no intent.
    MintWithoutIntent {
        /// Token id.
        jti: String,
    },
    /// An intent whose operation no mint was recorded for.
    IntentWithoutMint {
        /// Operation id.
        op_id: String,
    },
}

/// Reconciles intents, outcomes and the mint log on operation id.
#[must_use]
pub fn reconcile(
    intents: &[DispatchIntent],
    outcomes: &BTreeMap<String, Outcome>,
    mints: &[MintRecord],
    now_ms: u64,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let intent_ids: BTreeMap<&str, &DispatchIntent> =
        intents.iter().map(|i| (i.op_id.as_str(), i)).collect();
    let minted: BTreeMap<&str, &MintRecord> = mints
        .iter()
        .filter_map(|m| m.op_id.as_deref().map(|op| (op, m)))
        .collect();

    for intent in intents {
        let settled = matches!(
            outcomes.get(&intent.op_id),
            Some(Outcome::Committed | Outcome::Rejected | Outcome::NotSent)
        );
        if !settled && now_ms > intent.deadline_ms.saturating_add(RECONCILE_GRACE_MS) {
            findings.push(Finding::IntentWithoutOutcome {
                op_id: intent.op_id.clone(),
            });
        }
        let not_sent = outcomes.get(&intent.op_id) == Some(&Outcome::NotSent);
        if !minted.contains_key(intent.op_id.as_str()) && !not_sent {
            findings.push(Finding::IntentWithoutMint {
                op_id: intent.op_id.clone(),
            });
        }
    }
    for op_id in outcomes.keys() {
        if !intent_ids.contains_key(op_id.as_str()) {
            findings.push(Finding::OutcomeWithoutIntent {
                op_id: op_id.clone(),
            });
        }
    }
    for mint in mints {
        if let Some(op) = &mint.op_id {
            if !intent_ids.contains_key(op.as_str()) {
                findings.push(Finding::MintWithoutIntent {
                    jti: mint.jti.clone(),
                });
            }
        }
    }
    findings
}
