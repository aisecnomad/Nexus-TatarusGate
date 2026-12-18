//! Engine-level state verification for operation lifecycle invariants.
//!
//! [`EngineStateVerifier`] tracks operation state transitions (evaluate,
//! settle, release, close) and checks that the engine's internal bookkeeping
//! satisfies its invariants at any point in time.
//!
//! # Where each invariant is enforced
//!
//! One operation has one phase, so most invariants are enforced when a
//! transition is recorded: the transition is refused with a
//! [`TransitionError`] and the recorded state does not change. A caller must
//! treat a refusal as the violation; [`EngineStateVerifier::check_invariants`]
//! cannot report it afterwards. [`EngineStateVerifier::check_drained`] reports
//! the one invariant that only holds when no call is in flight.
//!
//! # What this module does not do
//!
//! Nothing feeds it. [`crate::DecisionEngine`] does not report its
//! evaluations, settlements or closes here, so the verifier checks only the
//! sequence a caller chooses to record. It is also not the node-state verifier
//! of `tatarus-node-state`, which checks the state a node shares with others.

use std::collections::BTreeMap;

use serde::Serialize;
use tatarus_core::OperationId;

use crate::engine::RecordedOutcome;

/// Which invariant the verifier checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum EngineStateInvariant {
    /// Every open operation was recorded via an evaluation.
    OperationsConsistent,
    /// No reservation outlives its operation: once no call is in flight, no
    /// operation is still open. Reported by
    /// [`EngineStateVerifier::check_drained`] only.
    NoOrphanReservations,
    /// Every evaluation produced exactly one outcome classification.
    OutcomeExhaustive,
    /// Only an allowed operation is settled.
    SettlementComplete,
    /// An operation is not both settled and released. Enforced when the
    /// transition is recorded; never reported by a check.
    NoDoubleFinalization,
    /// A closed operation takes no further transition. Enforced when the
    /// transition is recorded; never reported by a check.
    ClosedNotOpen,
}

/// A single invariant violation detected by [`EngineStateVerifier::check_invariants`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InvariantViolation {
    /// Which invariant was violated.
    pub invariant: EngineStateInvariant,
    /// Human-readable description of the violation.
    pub detail: String,
    /// Additional key-value context (e.g. the offending operation ID).
    pub context: BTreeMap<String, String>,
}

/// The lifecycle phase of a tracked operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum OperationPhase {
    /// Evaluation allowed the call and reserved budget; the operation awaits
    /// settlement, release or close.
    Open,
    /// Evaluation held the call for approval. The engine reserves nothing for a
    /// held call, so there is nothing to settle or release.
    Held,
    /// Budget settled at Gate 8.
    Settled,
    /// Budget released because the call was rejected before dispatch.
    Released,
    /// Operation closed by outcome.
    Closed,
}

/// A valid state transition observed by the verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum StateTransition {
    /// A new evaluation was recorded.
    Evaluated,
    /// An open operation was settled at Gate 8.
    Settled,
    /// An open operation's budget was released on rejection.
    Released,
    /// An operation was closed by outcome.
    Closed,
}

/// Why a state transition was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransitionError {
    /// The operation was never recorded via an evaluation.
    #[error("operation was never recorded")]
    UnknownOperation,
    /// The operation was already settled.
    #[error("operation was already settled")]
    AlreadySettled,
    /// The operation was already released.
    #[error("operation was already released")]
    AlreadyReleased,
    /// The operation was already closed.
    #[error("operation was already closed")]
    AlreadyClosed,
    /// The operation was allowed again while its first reservation is still
    /// open. The engine refuses a reused operation id for exactly this reason.
    #[error("operation already holds an open reservation")]
    AlreadyOpen,
    /// The requested transition is not valid from the current phase.
    #[error("invalid transition from {from} to {to}")]
    InvalidTransition {
        /// The current phase name.
        from: &'static str,
        /// The attempted phase name.
        to: &'static str,
    },
    /// The verifier reached [`MAX_TRACKED_VERIFIER_OPERATIONS`] with no terminal
    /// operations available to evict.
    #[error("state verifier capacity exceeded")]
    CapacityExceeded,
}

/// Maximum operations retained in [`EngineStateVerifier`] before the oldest
/// terminal (`Settled`, `Released`, `Closed`) entries are evicted.
pub const MAX_TRACKED_VERIFIER_OPERATIONS: usize = 65_536;

/// Tracks operation state transitions and checks engine-level invariants.
///
/// An allowed operation moves through `Open -> Settled | Released | Closed`,
/// a held one through `Held -> Open | Held | Released | Closed` on
/// re-evaluation or close. Settled, released and closed are terminal. The
/// verifier rejects illegal transitions (double settlement, settlement after
/// release, settlement of a held call, re-evaluation of a terminal operation,
/// etc.) and leaves the recorded state as it was.
#[derive(Debug, Clone)]
pub struct EngineStateVerifier {
    operations: BTreeMap<OperationId, OperationPhase>,
    outcomes: BTreeMap<OperationId, RecordedOutcome>,
    terminal_order: std::collections::VecDeque<OperationId>,
    evaluation_count: u64,
    violation_count: u64,
}

impl Default for EngineStateVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineStateVerifier {
    /// Creates a fresh verifier with no tracked operations.
    #[must_use]
    pub fn new() -> Self {
        Self {
            operations: BTreeMap::new(),
            outcomes: BTreeMap::new(),
            terminal_order: std::collections::VecDeque::new(),
            evaluation_count: 0,
            violation_count: 0,
        }
    }

    fn trim_terminal_if_full(&mut self) {
        while self.operations.len() >= MAX_TRACKED_VERIFIER_OPERATIONS {
            let Some(oldest) = self.terminal_order.pop_front() else {
                break;
            };
            if matches!(
                self.operations.get(&oldest),
                Some(OperationPhase::Settled | OperationPhase::Released | OperationPhase::Closed)
            ) {
                self.operations.remove(&oldest);
                self.outcomes.remove(&oldest);
            }
        }
    }

    /// Records an evaluation for `op` with the given `outcome`.
    ///
    /// The operation enters [`OperationPhase::Open`] for `Allow` (which
    /// reserves budget), [`OperationPhase::Held`] for `Hold` (which reserves
    /// nothing), or [`OperationPhase::Released`] for `Deny` (and for an
    /// unheld first evaluation ending in `BudgetExhausted` or `Outage`).
    ///
    /// An operation whose reservation is still open keeps it whatever is
    /// evaluated under its id. The engine refuses a reused id with a denial,
    /// and recording that denial must not make the open reservation look
    /// released: the evaluation is counted and the phase is unchanged.
    ///
    /// A held operation may be evaluated again: `Allow` opens it (the
    /// approval flow), `Hold`, `BudgetExhausted` and `Outage` keep it held so
    /// transient `429`/`503` retry responses do not permanently brick an
    /// approved retry, and `Deny` terminally releases it. A settled, released
    /// or closed operation is terminal: re-evaluating it under the same id is
    /// refused, so a denial or finalization can never be overwritten by a
    /// later evaluation. This is where
    /// [`EngineStateInvariant::NoDoubleFinalization`] and
    /// [`EngineStateInvariant::ClosedNotOpen`] are also enforced.
    ///
    /// Every call increments [`Self::evaluation_count`], including refusals.
    ///
    /// # Errors
    /// Returns [`TransitionError::AlreadyOpen`] if `op` is allowed while its
    /// reservation is still open,
    /// [`TransitionError::CapacityExceeded`] if the tracker is full of active
    /// `Open`/`Held` operations, and
    /// [`TransitionError::AlreadySettled`],
    /// [`TransitionError::AlreadyReleased`] or
    /// [`TransitionError::AlreadyClosed`] if `op` is already in that terminal
    /// phase. On any error the recorded phase and outcome do not change.
    pub fn record_evaluation(
        &mut self,
        op: &OperationId,
        outcome: RecordedOutcome,
    ) -> Result<StateTransition, TransitionError> {
        self.evaluation_count = self.evaluation_count.saturating_add(1);
        let was_held = match self.operations.get(op) {
            Some(OperationPhase::Open) => {
                return match outcome {
                    RecordedOutcome::Allow => Err(TransitionError::AlreadyOpen),
                    RecordedOutcome::Deny
                    | RecordedOutcome::Hold
                    | RecordedOutcome::BudgetExhausted
                    | RecordedOutcome::Outage => Ok(StateTransition::Evaluated),
                };
            }
            Some(OperationPhase::Settled) => return Err(TransitionError::AlreadySettled),
            Some(OperationPhase::Released) => return Err(TransitionError::AlreadyReleased),
            Some(OperationPhase::Closed) => return Err(TransitionError::AlreadyClosed),
            Some(OperationPhase::Held) => true,
            None => false,
        };
        if !self.operations.contains_key(op) {
            self.trim_terminal_if_full();
            if self.operations.len() >= MAX_TRACKED_VERIFIER_OPERATIONS {
                return Err(TransitionError::CapacityExceeded);
            }
        }
        self.outcomes.insert(op.clone(), outcome);
        let phase = match outcome {
            RecordedOutcome::Allow => OperationPhase::Open,
            RecordedOutcome::Hold => OperationPhase::Held,
            RecordedOutcome::BudgetExhausted | RecordedOutcome::Outage if was_held => {
                OperationPhase::Held
            }
            RecordedOutcome::Deny | RecordedOutcome::BudgetExhausted | RecordedOutcome::Outage => {
                self.terminal_order.push_back(op.clone());
                OperationPhase::Released
            }
        };
        self.operations.insert(op.clone(), phase);
        Ok(StateTransition::Evaluated)
    }

    /// Records that `op` was settled at Gate 8.
    ///
    /// # Errors
    /// Returns [`TransitionError`] if the operation is unknown, already
    /// settled, already released, or already closed.
    pub fn record_settlement(
        &mut self,
        op: &OperationId,
    ) -> Result<StateTransition, TransitionError> {
        self.check_transition(op, OperationPhase::Settled)
    }

    /// Records that `op`'s budget reservation was released (rejected call).
    ///
    /// # Errors
    /// Returns [`TransitionError`] if the operation is unknown, already
    /// settled, already released, or already closed.
    pub fn record_release(&mut self, op: &OperationId) -> Result<StateTransition, TransitionError> {
        self.check_transition(op, OperationPhase::Released)
    }

    /// Records that `op` was closed by outcome.
    ///
    /// # Errors
    /// Returns [`TransitionError`] if the operation is unknown, already
    /// closed, or in a phase that cannot transition to closed.
    pub fn record_close(&mut self, op: &OperationId) -> Result<StateTransition, TransitionError> {
        self.check_transition(op, OperationPhase::Closed)
    }

    /// Checks the invariants that can be read from the recorded state and
    /// returns any violations found.
    ///
    /// A refused transition is not among them: it changed nothing, so it leaves
    /// nothing here to find.
    #[must_use]
    pub fn check_invariants(&self) -> Vec<InvariantViolation> {
        let mut violations = Vec::new();

        // OperationsConsistent: every entry in operations was recorded via evaluation.
        for op in self.operations.keys() {
            if !self.outcomes.contains_key(op) {
                let mut ctx = BTreeMap::new();
                ctx.insert("operation_id".to_owned(), op.as_ref().to_owned());
                violations.push(InvariantViolation {
                    invariant: EngineStateInvariant::OperationsConsistent,
                    detail: "operation tracked without a recorded evaluation".to_owned(),
                    context: ctx,
                });
            }
        }

        // OutcomeExhaustive: every evaluated operation has an outcome.
        for op in self.outcomes.keys() {
            if !self.operations.contains_key(op) {
                let mut ctx = BTreeMap::new();
                ctx.insert("operation_id".to_owned(), op.as_ref().to_owned());
                violations.push(InvariantViolation {
                    invariant: EngineStateInvariant::OutcomeExhaustive,
                    detail: "outcome recorded without a tracked operation phase".to_owned(),
                    context: ctx,
                });
            }
        }

        // SettlementComplete: only an allowed operation is settled.
        for (op, phase) in &self.operations {
            if *phase == OperationPhase::Settled
                && let Some(outcome) = self.outcomes.get(op)
                && *outcome != RecordedOutcome::Allow
            {
                let mut ctx = BTreeMap::new();
                ctx.insert("operation_id".to_owned(), op.as_ref().to_owned());
                ctx.insert("outcome".to_owned(), format!("{outcome:?}"));
                violations.push(InvariantViolation {
                    invariant: EngineStateInvariant::SettlementComplete,
                    detail: "settled operation had a non-Allow outcome".to_owned(),
                    context: ctx,
                });
            }
        }

        // NoDoubleFinalization and ClosedNotOpen cannot be read from this
        // state: an operation has one phase, and `check_transition` refuses the
        // transition that would break either.

        violations
    }

    /// Reports every operation still [`OperationPhase::Open`] as a
    /// [`EngineStateInvariant::NoOrphanReservations`] violation.
    ///
    /// An open operation is a live budget reservation. That is the normal state
    /// of a call in flight, so call this only when none is: at shutdown, after
    /// a tree ends, or at the end of a test.
    #[must_use]
    pub fn check_drained(&self) -> Vec<InvariantViolation> {
        self.operations
            .iter()
            .filter(|(_, phase)| **phase == OperationPhase::Open)
            .map(|(op, _)| {
                let mut ctx = BTreeMap::new();
                ctx.insert("operation_id".to_owned(), op.as_ref().to_owned());
                InvariantViolation {
                    invariant: EngineStateInvariant::NoOrphanReservations,
                    detail: "operation still holds a reservation with no call in flight".to_owned(),
                    context: ctx,
                }
            })
            .collect()
    }

    /// Returns `true` if no invariant violations are detected.
    #[must_use]
    pub fn is_consistent(&self) -> bool {
        self.check_invariants().is_empty()
    }

    /// Total evaluations recorded.
    #[must_use]
    pub fn evaluation_count(&self) -> u64 {
        self.evaluation_count
    }

    /// Total invariant violations detected across all `check_invariants` calls.
    #[must_use]
    pub fn violation_count(&self) -> u64 {
        self.violation_count
    }

    /// Number of operations currently in the [`OperationPhase::Open`] phase.
    #[must_use]
    pub fn open_operations(&self) -> usize {
        self.operations
            .values()
            .filter(|p| **p == OperationPhase::Open)
            .count()
    }

    /// The current phase of `op`, if tracked.
    #[must_use]
    pub fn phase_of(&self, op: &OperationId) -> Option<OperationPhase> {
        self.operations.get(op).copied()
    }

    /// Total operations tracked (all phases).
    #[must_use]
    pub fn total_tracked(&self) -> usize {
        self.operations.len()
    }

    /// Snapshot of all current violations, incrementing the violation counter.
    pub fn check_and_count(&mut self) -> Vec<InvariantViolation> {
        let violations = self.check_invariants();
        let count: u64 = violations.len().try_into().unwrap_or(u64::MAX);
        self.violation_count = self.violation_count.saturating_add(count);
        violations
    }

    fn check_transition(
        &mut self,
        op: &OperationId,
        target: OperationPhase,
    ) -> Result<StateTransition, TransitionError> {
        let current = self
            .operations
            .get(op)
            .copied()
            .ok_or(TransitionError::UnknownOperation)?;

        match (current, target) {
            (OperationPhase::Open, OperationPhase::Settled) => {
                self.operations.insert(op.clone(), OperationPhase::Settled);
                self.terminal_order.push_back(op.clone());
                Ok(StateTransition::Settled)
            }
            (OperationPhase::Open, OperationPhase::Released) => {
                self.operations.insert(op.clone(), OperationPhase::Released);
                self.terminal_order.push_back(op.clone());
                Ok(StateTransition::Released)
            }
            (OperationPhase::Open, OperationPhase::Closed) => {
                self.operations.insert(op.clone(), OperationPhase::Closed);
                self.terminal_order.push_back(op.clone());
                Ok(StateTransition::Closed)
            }
            (OperationPhase::Settled, OperationPhase::Closed) => {
                self.operations.insert(op.clone(), OperationPhase::Closed);
                Ok(StateTransition::Closed)
            }
            (OperationPhase::Held, OperationPhase::Closed) => {
                self.operations.insert(op.clone(), OperationPhase::Closed);
                self.terminal_order.push_back(op.clone());
                Ok(StateTransition::Closed)
            }
            (OperationPhase::Released, OperationPhase::Closed) => {
                self.operations.insert(op.clone(), OperationPhase::Closed);
                Ok(StateTransition::Closed)
            }
            (OperationPhase::Settled, OperationPhase::Settled) => {
                Err(TransitionError::AlreadySettled)
            }
            (OperationPhase::Released, OperationPhase::Released) => {
                Err(TransitionError::AlreadyReleased)
            }
            (OperationPhase::Closed, OperationPhase::Closed) => Err(TransitionError::AlreadyClosed),
            (OperationPhase::Closed, _) => Err(TransitionError::AlreadyClosed),
            (from, _to) => Err(TransitionError::InvalidTransition {
                from: phase_name(from),
                to: phase_name(target),
            }),
        }
    }
}

fn phase_name(phase: OperationPhase) -> &'static str {
    match phase {
        OperationPhase::Open => "Open",
        OperationPhase::Held => "Held",
        OperationPhase::Settled => "Settled",
        OperationPhase::Released => "Released",
        OperationPhase::Closed => "Closed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(n: u8) -> OperationId {
        let mut bytes = [0u8; 16];
        bytes[0] = n;
        OperationId::from_random(bytes)
    }

    #[test]
    fn new_verifier_is_consistent() {
        let v = EngineStateVerifier::new();
        assert!(v.is_consistent());
        assert_eq!(v.evaluation_count(), 0);
        assert_eq!(v.violation_count(), 0);
        assert_eq!(v.open_operations(), 0);
        assert_eq!(v.total_tracked(), 0);
    }

    #[test]
    fn default_matches_new() {
        let a = EngineStateVerifier::new();
        let b = EngineStateVerifier::default();
        assert_eq!(a.evaluation_count(), b.evaluation_count());
        assert_eq!(a.open_operations(), b.open_operations());
    }

    #[test]
    fn record_allow_marks_open() {
        let mut v = EngineStateVerifier::new();
        let id = op(1);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        assert_eq!(v.evaluation_count(), 1);
        assert_eq!(v.open_operations(), 1);
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Open));
        assert!(v.is_consistent());
    }

    #[test]
    fn record_deny_marks_released() {
        let mut v = EngineStateVerifier::new();
        let id = op(2);
        v.record_evaluation(&id, RecordedOutcome::Deny).unwrap();
        assert_eq!(v.open_operations(), 0);
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Released));
        assert!(v.is_consistent());
    }

    /// The engine returns a hold before it reserves budget, so a held
    /// operation has no reservation to settle or release.
    #[test]
    fn a_held_operation_holds_no_reservation() {
        let mut v = EngineStateVerifier::new();
        let id = op(3);
        v.record_evaluation(&id, RecordedOutcome::Hold).unwrap();
        assert_eq!(v.open_operations(), 0);
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Held));
        assert!(matches!(
            v.record_settlement(&id).unwrap_err(),
            TransitionError::InvalidTransition { from: "Held", .. }
        ));
        assert!(matches!(
            v.record_release(&id).unwrap_err(),
            TransitionError::InvalidTransition { from: "Held", .. }
        ));
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Held));
        assert!(v.check_drained().is_empty());
        assert_eq!(v.record_close(&id).unwrap(), StateTransition::Closed);
    }

    #[test]
    fn a_held_operation_can_be_evaluated_again_once_approved() {
        let mut v = EngineStateVerifier::new();
        let id = op(6);
        v.record_evaluation(&id, RecordedOutcome::Hold).unwrap();
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Open));
        assert_eq!(v.record_settlement(&id).unwrap(), StateTransition::Settled);
    }

    /// The engine denies a call that reuses the id of an open operation.
    /// Recording that denial must not make the open reservation look released.
    #[test]
    fn a_denial_under_an_open_operations_id_leaves_its_reservation_open() {
        let mut v = EngineStateVerifier::new();
        let id = op(7);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        for outcome in [
            RecordedOutcome::Deny,
            RecordedOutcome::Hold,
            RecordedOutcome::BudgetExhausted,
            RecordedOutcome::Outage,
        ] {
            v.record_evaluation(&id, outcome).unwrap();
            assert_eq!(v.phase_of(&id), Some(OperationPhase::Open), "{outcome:?}");
        }
        assert_eq!(v.evaluation_count(), 5);
        assert_eq!(v.check_drained().len(), 1);
        // The reservation is still the allowed call's, and settles as one.
        assert_eq!(v.record_settlement(&id).unwrap(), StateTransition::Settled);
        assert!(v.is_consistent());
    }

    #[test]
    fn allowing_an_operation_that_is_still_open_is_refused() {
        let mut v = EngineStateVerifier::new();
        let id = op(8);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        assert_eq!(
            v.record_evaluation(&id, RecordedOutcome::Allow)
                .unwrap_err(),
            TransitionError::AlreadyOpen,
        );
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Open));
    }

    #[test]
    fn an_operation_left_open_is_an_orphan_once_drained() {
        let mut v = EngineStateVerifier::new();
        let settled = op(60);
        let orphan = op(61);
        v.record_evaluation(&settled, RecordedOutcome::Allow)
            .unwrap();
        v.record_evaluation(&orphan, RecordedOutcome::Allow)
            .unwrap();
        v.record_settlement(&settled).unwrap();
        let viols = v.check_drained();
        assert_eq!(viols.len(), 1);
        assert_eq!(
            viols[0].invariant,
            EngineStateInvariant::NoOrphanReservations
        );
        assert_eq!(
            viols[0].context.get("operation_id").map(String::as_str),
            Some(orphan.as_ref()),
        );
        v.record_release(&orphan).unwrap();
        assert!(v.check_drained().is_empty());
    }

    #[test]
    fn record_budget_exhausted_marks_released() {
        let mut v = EngineStateVerifier::new();
        let id = op(4);
        v.record_evaluation(&id, RecordedOutcome::BudgetExhausted)
            .unwrap();
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Released));
    }

    #[test]
    fn record_outage_marks_released() {
        let mut v = EngineStateVerifier::new();
        let id = op(5);
        v.record_evaluation(&id, RecordedOutcome::Outage).unwrap();
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Released));
    }

    #[test]
    fn settlement_closes_open_operation() {
        let mut v = EngineStateVerifier::new();
        let id = op(10);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        let t = v.record_settlement(&id);
        assert!(t.is_ok());
        assert_eq!(t.unwrap(), StateTransition::Settled);
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Settled));
        assert_eq!(v.open_operations(), 0);
        assert!(v.is_consistent());
    }

    #[test]
    fn double_settlement_is_error() {
        let mut v = EngineStateVerifier::new();
        let id = op(11);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        v.record_settlement(&id).unwrap();
        let err = v.record_settlement(&id).unwrap_err();
        assert_eq!(err, TransitionError::AlreadySettled);
    }

    #[test]
    fn release_on_open_operation() {
        let mut v = EngineStateVerifier::new();
        let id = op(12);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        let t = v.record_release(&id).unwrap();
        assert_eq!(t, StateTransition::Released);
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Released));
    }

    #[test]
    fn close_on_settled_operation() {
        let mut v = EngineStateVerifier::new();
        let id = op(13);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        v.record_settlement(&id).unwrap();
        let t = v.record_close(&id).unwrap();
        assert_eq!(t, StateTransition::Closed);
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Closed));
    }

    #[test]
    fn close_on_released_operation() {
        let mut v = EngineStateVerifier::new();
        let id = op(14);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        v.record_release(&id).unwrap();
        let t = v.record_close(&id).unwrap();
        assert_eq!(t, StateTransition::Closed);
    }

    #[test]
    fn unknown_operation_settlement_error() {
        let mut v = EngineStateVerifier::new();
        let id = op(20);
        let err = v.record_settlement(&id).unwrap_err();
        assert_eq!(err, TransitionError::UnknownOperation);
    }

    #[test]
    fn unknown_operation_release_error() {
        let mut v = EngineStateVerifier::new();
        let id = op(21);
        let err = v.record_release(&id).unwrap_err();
        assert_eq!(err, TransitionError::UnknownOperation);
    }

    #[test]
    fn unknown_operation_close_error() {
        let mut v = EngineStateVerifier::new();
        let id = op(22);
        let err = v.record_close(&id).unwrap_err();
        assert_eq!(err, TransitionError::UnknownOperation);
    }

    #[test]
    fn settled_then_settled_is_error() {
        let mut v = EngineStateVerifier::new();
        let id = op(30);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        v.record_settlement(&id).unwrap();
        assert_eq!(
            v.record_settlement(&id).unwrap_err(),
            TransitionError::AlreadySettled,
        );
    }

    #[test]
    fn released_then_settled_is_error() {
        let mut v = EngineStateVerifier::new();
        let id = op(31);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        v.record_release(&id).unwrap();
        let err = v.record_settlement(&id).unwrap_err();
        assert!(matches!(err, TransitionError::InvalidTransition { .. }));
    }

    #[test]
    fn closed_then_anything_is_error() {
        let mut v = EngineStateVerifier::new();
        let id = op(32);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        v.record_settlement(&id).unwrap();
        v.record_close(&id).unwrap();
        assert_eq!(
            v.record_settlement(&id).unwrap_err(),
            TransitionError::AlreadyClosed,
        );
        assert_eq!(
            v.record_release(&id).unwrap_err(),
            TransitionError::AlreadyClosed,
        );
        assert_eq!(
            v.record_close(&id).unwrap_err(),
            TransitionError::AlreadyClosed,
        );
    }

    #[test]
    fn multiple_operations_tracked() {
        let mut v = EngineStateVerifier::new();
        let a = op(40);
        let b = op(41);
        let c = op(42);
        v.record_evaluation(&a, RecordedOutcome::Allow).unwrap();
        v.record_evaluation(&b, RecordedOutcome::Deny).unwrap();
        v.record_evaluation(&c, RecordedOutcome::Hold).unwrap();
        assert_eq!(v.evaluation_count(), 3);
        assert_eq!(v.total_tracked(), 3);
        assert_eq!(v.open_operations(), 1); // a (Allow); c (Hold) reserves nothing
        assert!(v.is_consistent());
    }

    #[test]
    fn evaluation_count_accurate_across_many() {
        let mut v = EngineStateVerifier::new();
        for i in 0..50u8 {
            v.record_evaluation(&op(i), RecordedOutcome::Allow).unwrap();
        }
        assert_eq!(v.evaluation_count(), 50);
    }

    #[test]
    fn check_and_count_increments_violations() {
        let mut v = EngineStateVerifier::new();
        // Clean state: no violations.
        let viols = v.check_and_count();
        assert!(viols.is_empty());
        assert_eq!(v.violation_count(), 0);
    }

    #[test]
    fn settlement_of_non_allow_detected() {
        let mut v = EngineStateVerifier::new();
        let id = op(50);
        // Force an inconsistent state: record as Deny (which auto-releases),
        // but then manually check settlement invariant.
        v.record_evaluation(&id, RecordedOutcome::Deny).unwrap();
        // Manually tamper to test invariant detection.
        v.operations.insert(id.clone(), OperationPhase::Settled);
        let viols = v.check_invariants();
        assert!(!viols.is_empty());
        assert!(
            viols
                .iter()
                .any(|vi| vi.invariant == EngineStateInvariant::SettlementComplete)
        );
    }

    #[test]
    fn invariant_violation_serializes() {
        let viol = InvariantViolation {
            invariant: EngineStateInvariant::OperationsConsistent,
            detail: "test violation".to_owned(),
            context: BTreeMap::new(),
        };
        let json = serde_json::to_string(&viol);
        assert!(json.is_ok());
        let text = json.unwrap();
        assert!(text.contains("OperationsConsistent"));
        assert!(text.contains("test violation"));
    }

    /// A denial is terminal: allowing the same id afterwards must not flip
    /// the operation back to Open or erase the recorded denial.
    #[test]
    fn a_denied_operation_cannot_be_allowed_under_the_same_id() {
        let mut v = EngineStateVerifier::new();
        let id = op(70);
        v.record_evaluation(&id, RecordedOutcome::Deny).unwrap();
        assert_eq!(
            v.record_evaluation(&id, RecordedOutcome::Allow)
                .unwrap_err(),
            TransitionError::AlreadyReleased,
        );
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Released));
        assert_eq!(v.outcomes.get(&id), Some(&RecordedOutcome::Deny));
        assert!(v.check_drained().is_empty());
        assert!(v.is_consistent());
    }

    #[test]
    fn a_settled_operation_cannot_be_reevaluated() {
        let mut v = EngineStateVerifier::new();
        let id = op(71);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        v.record_settlement(&id).unwrap();
        for outcome in [RecordedOutcome::Allow, RecordedOutcome::Deny] {
            assert_eq!(
                v.record_evaluation(&id, outcome).unwrap_err(),
                TransitionError::AlreadySettled,
                "{outcome:?}",
            );
            assert_eq!(v.phase_of(&id), Some(OperationPhase::Settled));
            assert_eq!(v.outcomes.get(&id), Some(&RecordedOutcome::Allow));
        }
        assert!(v.check_drained().is_empty());
    }

    #[test]
    fn a_closed_operation_cannot_be_reevaluated() {
        let mut v = EngineStateVerifier::new();
        let id = op(72);
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        v.record_settlement(&id).unwrap();
        v.record_close(&id).unwrap();
        assert_eq!(
            v.record_evaluation(&id, RecordedOutcome::Allow)
                .unwrap_err(),
            TransitionError::AlreadyClosed,
        );
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Closed));
        assert_eq!(v.outcomes.get(&id), Some(&RecordedOutcome::Allow));
        assert!(v.check_drained().is_empty());
    }

    /// The approval flow only opens a held call on Allow; a denial on
    /// re-evaluation releases it, and from there the id is terminal.
    #[test]
    fn a_held_operation_denied_on_reevaluation_is_released() {
        let mut v = EngineStateVerifier::new();
        let id = op(73);
        v.record_evaluation(&id, RecordedOutcome::Hold).unwrap();
        v.record_evaluation(&id, RecordedOutcome::Deny).unwrap();
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Released));
        assert_eq!(v.outcomes.get(&id), Some(&RecordedOutcome::Deny));
        assert_eq!(
            v.record_evaluation(&id, RecordedOutcome::Allow)
                .unwrap_err(),
            TransitionError::AlreadyReleased,
        );
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Released));
    }

    #[test]
    fn held_operation_survives_transient_outage_and_budget_exhausted() {
        let mut v = EngineStateVerifier::new();
        let id = op(74);
        v.record_evaluation(&id, RecordedOutcome::Hold).unwrap();
        v.record_evaluation(&id, RecordedOutcome::Outage).unwrap();
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Held));
        v.record_evaluation(&id, RecordedOutcome::BudgetExhausted)
            .unwrap();
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Held));
        v.record_evaluation(&id, RecordedOutcome::Allow).unwrap();
        assert_eq!(v.phase_of(&id), Some(OperationPhase::Open));
        assert_eq!(v.record_settlement(&id).unwrap(), StateTransition::Settled);
        assert!(v.is_consistent());
    }

    fn verifier_in_phase(phase: OperationPhase, id: &OperationId) -> EngineStateVerifier {
        let mut v = EngineStateVerifier::new();
        match phase {
            OperationPhase::Open => {
                v.record_evaluation(id, RecordedOutcome::Allow).unwrap();
            }
            OperationPhase::Held => {
                v.record_evaluation(id, RecordedOutcome::Hold).unwrap();
            }
            OperationPhase::Settled => {
                v.record_evaluation(id, RecordedOutcome::Allow).unwrap();
                v.record_settlement(id).unwrap();
            }
            OperationPhase::Released => {
                v.record_evaluation(id, RecordedOutcome::Deny).unwrap();
            }
            OperationPhase::Closed => {
                v.record_evaluation(id, RecordedOutcome::Allow).unwrap();
                v.record_settlement(id).unwrap();
                v.record_close(id).unwrap();
            }
        }
        assert_eq!(v.phase_of(id), Some(phase));
        v
    }

    /// Exhaustive phase × outcome matrix for `record_evaluation`: every one
    /// of the 25 cells asserts the exact result, phase and recorded outcome.
    /// Terminal phases (Settled/Released/Closed) refuse every outcome and
    /// keep their outcome; Open keeps its reservation; only Held moves.
    #[test]
    fn record_evaluation_phase_outcome_matrix_is_exhaustive() {
        use OperationPhase::{Closed, Held, Open, Released, Settled};
        use RecordedOutcome::{Allow, BudgetExhausted, Deny, Hold, Outage};

        // (existing phase, outcome, expected result, expected phase,
        //  expected recorded outcome)
        type Case = (
            OperationPhase,
            RecordedOutcome,
            Result<StateTransition, TransitionError>,
            OperationPhase,
            RecordedOutcome,
        );
        let ok = Ok(StateTransition::Evaluated);
        let cases: [Case; 25] = [
            (Open, Allow, Err(TransitionError::AlreadyOpen), Open, Allow),
            (Open, Deny, ok.clone(), Open, Allow),
            (Open, Hold, ok.clone(), Open, Allow),
            (Open, BudgetExhausted, ok.clone(), Open, Allow),
            (Open, Outage, ok.clone(), Open, Allow),
            (Held, Allow, ok.clone(), Open, Allow),
            (Held, Deny, ok.clone(), Released, Deny),
            (Held, Hold, ok.clone(), Held, Hold),
            (Held, BudgetExhausted, ok.clone(), Held, BudgetExhausted),
            (Held, Outage, ok.clone(), Held, Outage),
            (
                Settled,
                Allow,
                Err(TransitionError::AlreadySettled),
                Settled,
                Allow,
            ),
            (
                Settled,
                Deny,
                Err(TransitionError::AlreadySettled),
                Settled,
                Allow,
            ),
            (
                Settled,
                Hold,
                Err(TransitionError::AlreadySettled),
                Settled,
                Allow,
            ),
            (
                Settled,
                BudgetExhausted,
                Err(TransitionError::AlreadySettled),
                Settled,
                Allow,
            ),
            (
                Settled,
                Outage,
                Err(TransitionError::AlreadySettled),
                Settled,
                Allow,
            ),
            (
                Released,
                Allow,
                Err(TransitionError::AlreadyReleased),
                Released,
                Deny,
            ),
            (
                Released,
                Deny,
                Err(TransitionError::AlreadyReleased),
                Released,
                Deny,
            ),
            (
                Released,
                Hold,
                Err(TransitionError::AlreadyReleased),
                Released,
                Deny,
            ),
            (
                Released,
                BudgetExhausted,
                Err(TransitionError::AlreadyReleased),
                Released,
                Deny,
            ),
            (
                Released,
                Outage,
                Err(TransitionError::AlreadyReleased),
                Released,
                Deny,
            ),
            (
                Closed,
                Allow,
                Err(TransitionError::AlreadyClosed),
                Closed,
                Allow,
            ),
            (
                Closed,
                Deny,
                Err(TransitionError::AlreadyClosed),
                Closed,
                Allow,
            ),
            (
                Closed,
                Hold,
                Err(TransitionError::AlreadyClosed),
                Closed,
                Allow,
            ),
            (
                Closed,
                BudgetExhausted,
                Err(TransitionError::AlreadyClosed),
                Closed,
                Allow,
            ),
            (
                Closed,
                Outage,
                Err(TransitionError::AlreadyClosed),
                Closed,
                Allow,
            ),
        ];

        for (index, (phase, outcome, expected, expected_phase, expected_outcome)) in
            cases.into_iter().enumerate()
        {
            let id = op(80);
            let mut v = verifier_in_phase(phase, &id);
            let before = v.evaluation_count();
            assert_eq!(
                v.record_evaluation(&id, outcome),
                expected,
                "cell {index}: {phase:?} + {outcome:?}",
            );
            assert_eq!(
                v.phase_of(&id),
                Some(expected_phase),
                "cell {index}: {phase:?} + {outcome:?}",
            );
            assert_eq!(
                v.outcomes.get(&id),
                Some(&expected_outcome),
                "cell {index}: {phase:?} + {outcome:?}",
            );
            // Refusals are counted too, uniformly.
            assert_eq!(v.evaluation_count(), before + 1, "cell {index}");
            assert!(v.is_consistent(), "cell {index}");
        }
    }

    #[test]
    fn phase_of_unknown_is_none() {
        let v = EngineStateVerifier::new();
        assert_eq!(v.phase_of(&op(99)), None);
    }
}
