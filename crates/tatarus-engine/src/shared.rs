//! One engine for all the calls of a gateway.
//!
//! [`DecisionEngine::evaluate_call`] takes the engine exclusively from start
//! to finish, and part of that time is spent waiting for the policy advisor.
//! Behind one lock, a gateway would then ask the advisor about one call at a
//! time, and every other call would wait for an answer that has nothing to do
//! with it.
//!
//! [`SharedEngine`] releases the lock across policy and grant-counter calls.
//!
//! 1. A short hold copies a pointer to the rules in force.
//! 2. Gate 4, the record check, Cedar and the advisor run without the lock.
//! 3. A second hold reserves the budget, counts the call and opens the
//!    operation. It first refuses a permit that no longer counts: the rules
//!    were replaced, the operation was used, or the grant ended.
//! 4. If needed, charge the grant counter outside the lock, then acquire
//!    the lock again to check the rules and grant window before returning.
//!
//! Step 3 is one critical section, so concurrent calls cannot together pass a
//! budget, a tree limit or a detector threshold that each of them alone would
//! respect. A durable accounting sync can still wait under this lock.

use std::path::Path;
use std::sync::Mutex;

use tatarus_core::Clock;

use crate::advisor::PolicyAdvisorPort;
use crate::engine::{ApprovalAssessment, DecisionEngine, EngineCallRequest, EvaluationOutput};

/// A panic or accounting persistence failure interrupted the engine. Its
/// budget and open operations cannot be trusted for another call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("decision engine state unavailable; failing closed")]
pub struct EnginePoisoned;

/// A [`DecisionEngine`] that many threads evaluate calls on at once.
pub struct SharedEngine {
    engine: Mutex<State>,
}

struct State {
    engine: DecisionEngine,
    journal: Option<crate::accounting::LocalAccounting>,
    failed: bool,
    used: bool,
}

struct DebitPanicGuard<'a> {
    shared: &'a SharedEngine,
    armed: bool,
}

impl Drop for DebitPanicGuard<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut state) = self.shared.engine.lock()
        {
            state.failed = true;
        }
    }
}

impl SharedEngine {
    /// Shares `engine`.
    #[must_use]
    pub const fn new(engine: DecisionEngine) -> Self {
        Self {
            engine: Mutex::new(State {
                engine,
                journal: None,
                failed: false,
                used: false,
            }),
        }
    }

    /// Recover accounting from a private local directory, or explicitly
    /// initialize its first snapshot on Unix. This must run before serving calls.
    /// The journal keeps one exclusive local writer for this engine's lifetime.
    /// It does not enable multiple replicas. Unknown operations and their
    /// reservations remain charged after a restart until reconciled.
    ///
    /// # Errors
    /// Refuses missing/corrupt established state, another writer, unsafe files,
    /// incompatible limits, or an already configured or failed engine.
    pub fn enable_local_accounting(
        &self,
        directory: &Path,
        initialize: bool,
    ) -> Result<(), crate::AccountingError> {
        let mut state = self
            .engine
            .lock()
            .map_err(|_| crate::AccountingError::Invalid)?;
        if state.failed || state.journal.is_some() || state.used {
            return Err(crate::AccountingError::InUse);
        }
        // Any failed restore may have modified part of the engine. Never use
        // that partial state, even if the caller chooses to keep this object.
        state.failed = true;
        let journal =
            crate::accounting::LocalAccounting::open(directory, initialize, &mut state.engine)?;
        state.journal = Some(journal);
        state.failed = false;
        Ok(())
    }

    /// Replace the policy engine. With durable accounting the replacement
    /// inherits all live reservations, budgets, detector history and tombstones.
    /// An incompatible replacement leaves the existing engine in service.
    ///
    /// # Errors
    /// Refuses incompatible settings, an unavailable engine, or pending debits.
    /// In-place policy swaps can proceed while a debit is pending.
    pub fn replace_engine(
        &self,
        mut replacement: DecisionEngine,
    ) -> Result<(), crate::AccountingError> {
        self.with(|current| {
            if current.has_pending_debit() {
                return Err(crate::AccountingError::Configuration);
            }
            if current.accounting_id.is_some() {
                replacement.restore_accounting(current.accounting_snapshot()?)?;
                replacement.accounting_id.clone_from(&current.accounting_id);
            }
            *current = replacement;
            Ok(())
        })
        .map_err(|_| crate::AccountingError::Invalid)?
    }

    /// Pre-validates a hot [`tatarus_policy::PolicyStore`] replacement without
    /// modifying live engine state.
    ///
    /// # Errors
    /// Returns [`crate::PolicyReloadError`] if the engine is poisoned or if
    /// trust-domain / version-monotonicity checks fail.
    pub fn check_policy_store_replacement(
        &self,
        next: &tatarus_policy::PolicyStore,
    ) -> Result<crate::PolicyStoreSwap, crate::PolicyReloadError> {
        self.inspect(|engine| engine.check_policy_store_replacement(next))?
    }

    /// Hot-swaps the active [`tatarus_policy::PolicyStore`] in place while
    /// preserving all live budgets, behaviour history, task grants, and
    /// open/finalized operations — in both in-memory and durable-accounting modes.
    ///
    /// Concurrent evaluations already in flight under the previous snapshot
    /// fail closed at commit time because `Arc<Rules>` changes.
    ///
    /// # Errors
    /// Returns [`crate::PolicyReloadError`] if the engine is poisoned, fencing
    /// fails, or trust-domain / monotonicity checks fail.
    pub fn replace_policy_store(
        &self,
        next: tatarus_policy::PolicyStore,
    ) -> Result<crate::PolicyStoreSwap, crate::PolicyReloadError> {
        let mut state = self.engine.lock().map_err(|_| EnginePoisoned)?;
        if state.failed {
            return Err(EnginePoisoned.into());
        }
        if let Some(journal) = &state.journal
            && journal.check_fenced(&state.engine).is_err()
        {
            state.failed = true;
            return Err(EnginePoisoned.into());
        }
        state.engine.replace_policy_store(next)
    }

    /// Runs `f` on the engine, for instance to close an operation. Replacing
    /// a durable engine here fences it. Use [`Self::replace_engine`] for reloads.
    /// Every other call waits until `f` returns, so `f` must not
    /// wait for another service. Use [`Self::evaluate_call`] to evaluate.
    ///
    /// # Errors
    /// [`EnginePoisoned`] after a panic or durable accounting failure. An
    /// accounting error withholds the current output and every later call.
    pub fn with<T>(&self, f: impl FnOnce(&mut DecisionEngine) -> T) -> Result<T, EnginePoisoned> {
        let mut state = self.engine.lock().map_err(|_| EnginePoisoned)?;
        if state.failed {
            return Err(EnginePoisoned);
        }
        state.used = true;
        let output = f(&mut state.engine);
        let State {
            engine,
            journal,
            failed,
            ..
        } = &mut *state;
        if let Some(journal) = journal
            && journal.persist(engine).is_err()
        {
            // Never return an Allow or release authority after an uncertain
            // write. The prior snapshot preserves every earlier reservation.
            *failed = true;
            return Err(EnginePoisoned);
        }
        Ok(output)
    }

    /// Runs `f` read-only on the engine without persisting accounting state,
    /// while still verifying durable accounting directory and inode fencing.
    ///
    /// Use this for policy-store queries, permit sealing, and metrics that do
    /// not mutate budgets, behaviour counters, or open operations.
    ///
    /// # Errors
    /// [`EnginePoisoned`] after a panic or durable accounting/fencing failure.
    pub fn inspect<T>(&self, f: impl FnOnce(&DecisionEngine) -> T) -> Result<T, EnginePoisoned> {
        let mut state = self.engine.lock().map_err(|_| EnginePoisoned)?;
        if state.failed {
            return Err(EnginePoisoned);
        }
        state.used = true;
        if let Some(journal) = &state.journal
            && journal.check_fenced(&state.engine).is_err()
        {
            state.failed = true;
            return Err(EnginePoisoned);
        }
        Ok(f(&state.engine))
    }

    /// Evaluates one call as [`DecisionEngine::evaluate_call`] does, without
    /// holding up the others while `advisor` or [`crate::GrantCounter::debit`]
    /// answers.
    ///
    /// The time is read from `clock` when the call is judged, and again under
    /// the lock when it is committed. Budgets, windows and limits see calls in
    /// the order in which they were counted, while external cumulative grant
    /// debits execute outside the global mutex against fenced reservations.
    ///
    /// # Errors
    /// [`EnginePoisoned`] when the engine's state cannot be trusted. Nothing
    /// was allowed.
    pub fn evaluate_call(
        &self,
        req: &EngineCallRequest<'_>,
        advisor: &mut dyn PolicyAdvisorPort,
        clock: &dyn Clock,
    ) -> Result<EvaluationOutput, EnginePoisoned> {
        let evaluation = self.inspect(|engine| engine.begin(req))?;
        let judgement = evaluation.judge(req, advisor, clock.now());
        let step = self.with(|engine| engine.prepare_commit(req, judgement, clock.now()))?;
        self.finish_commit(req, step, clock)
    }

    /// Evaluate the buffered gateway path with a write fence per tenant and
    /// delegation tree. Previous open calls block a write before any budget
    /// reservation or grant debit. The check and new reservation share one
    /// lock, including when calls finished policy evaluation concurrently.
    ///
    /// # Errors
    /// [`EnginePoisoned`] when the state or its durable snapshot is unavailable.
    pub fn evaluate_gateway_call(
        &self,
        req: &EngineCallRequest<'_>,
        advisor: &mut dyn PolicyAdvisorPort,
        clock: &dyn Clock,
    ) -> Result<EvaluationOutput, EnginePoisoned> {
        let evaluation = self.inspect(|engine| engine.begin(req))?;
        let judgement = evaluation.judge(req, advisor, clock.now());
        let step =
            self.with(|engine| engine.prepare_commit_gateway(req, judgement, clock.now()))?;
        self.finish_commit(req, step, clock)
    }

    fn finish_commit(
        &self,
        req: &EngineCallRequest<'_>,
        step: crate::engine::CommitStep,
        clock: &dyn Clock,
    ) -> Result<EvaluationOutput, EnginePoisoned> {
        match step {
            std::ops::ControlFlow::Break(output) => Ok(output),
            std::ops::ControlFlow::Continue(pending) => {
                let mut guard = DebitPanicGuard {
                    shared: self,
                    armed: true,
                };
                let debited = pending.execute_debit(&req.operation_id);
                guard.armed = false;
                self.with(|engine| engine.finish_grant_debit(req, *pending, debited, clock.now()))
            }
        }
    }

    /// Assesses a call through Gate 4, Cedar, and any configured advisor
    /// without reserving budgets, debiting grant counters, or opening an
    /// operation. Used by the processor's write-authority control plane to
    /// derive exact holding rules and `policy_version` from live policy.
    ///
    /// # Errors
    /// [`EnginePoisoned`] when the engine's state cannot be trusted.
    pub fn assess_for_approval(
        &self,
        req: &EngineCallRequest<'_>,
        advisor: &mut dyn PolicyAdvisorPort,
        clock: &dyn Clock,
    ) -> Result<ApprovalAssessment, EnginePoisoned> {
        let evaluation = self.inspect(|engine| engine.begin(req))?;
        Ok(evaluation.assess_for_approval(req, advisor, clock.now()))
    }
}
