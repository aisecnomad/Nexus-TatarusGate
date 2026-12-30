//! One engine for all the calls of a gateway.
//!
//! [`DecisionEngine::evaluate_call`] takes the engine exclusively from start
//! to finish, and part of that time is spent waiting for the policy advisor.
//! Behind one lock, a gateway would then ask the advisor about one call at a
//! time, and every other call would wait for an answer that has nothing to do
//! with it.
//!
//! [`SharedEngine`] takes the lock twice for each call, and never while the
//! call waits for anything:
//!
//! 1. A short hold copies a pointer to the rules in force.
//! 2. Gate 4, the record check, Cedar and the advisor run without the lock.
//! 3. A second hold reserves the budget, counts the call and opens the
//!    operation. It first refuses a permit that no longer counts: the rules
//!    were replaced, the operation was used, or the grant ended.
//!
//! Step 3 is one critical section, so concurrent calls cannot together pass a
//! budget, a tree limit or a detector threshold that each of them alone would
//! respect. One thing in it can still wait: the debit of a cumulative grant,
//! in a deployment that has a [`crate::GrantCounter`].

use std::sync::Mutex;

use tatarus_core::Clock;

use crate::advisor::PolicyAdvisorPort;
use crate::engine::{ApprovalAssessment, DecisionEngine, EngineCallRequest, EvaluationOutput};

/// A panic interrupted a change to the engine. Its budget and its open
/// operations can no longer be trusted, so the caller must refuse the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("decision engine lock poisoned; failing closed")]
pub struct EnginePoisoned;

/// A [`DecisionEngine`] that many threads evaluate calls on at once.
pub struct SharedEngine {
    engine: Mutex<DecisionEngine>,
}

impl SharedEngine {
    /// Shares `engine`.
    #[must_use]
    pub const fn new(engine: DecisionEngine) -> Self {
        Self {
            engine: Mutex::new(engine),
        }
    }

    /// Runs `f` on the engine, for instance to close an operation or replace
    /// the engine. Every other call waits until `f` returns, so `f` must not
    /// wait for another service. Use [`Self::evaluate_call`] to evaluate.
    ///
    /// # Errors
    /// [`EnginePoisoned`], without calling `f`, after a panic in an earlier `f`
    /// or commit.
    pub fn with<T>(&self, f: impl FnOnce(&mut DecisionEngine) -> T) -> Result<T, EnginePoisoned> {
        let mut engine = self.engine.lock().map_err(|_| EnginePoisoned)?;
        Ok(f(&mut engine))
    }

    /// Evaluates one call as [`DecisionEngine::evaluate_call`] does, without
    /// holding up the others while `advisor` answers.
    ///
    /// The time is read from `clock` twice: when the call is judged, and
    /// again under the lock when it is committed. Budgets, windows and limits
    /// then see calls in the order in which they were counted.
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
        let evaluation = self.with(|engine| engine.begin(req))?;
        let judgement = evaluation.judge(req, advisor, clock.now());
        self.with(|engine| engine.commit(req, judgement, clock.now()))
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
        let evaluation = self.with(|engine| engine.begin(req))?;
        Ok(evaluation.assess_for_approval(req, advisor, clock.now()))
    }
}
