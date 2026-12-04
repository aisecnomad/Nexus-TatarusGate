use crate::error::PolicyError;
use std::time::Instant;

/// Enforces a wall-clock deadline on policy evaluation.
///
/// An unbounded evaluation loop is a denial-of-wallet risk (CWE-400).
/// The deadline gate is checked before evaluation begins and can be
/// checked at intermediate points. If the deadline has passed, the
/// evaluation is denied without running the policy engine.
#[derive(Debug)]
pub struct EvaluationDeadline {
    start: Instant,
    timeout_ms: u64,
}

impl EvaluationDeadline {
    #[must_use]
    pub fn new(timeout_ms: u64) -> Self {
        Self {
            start: Instant::now(),
            timeout_ms,
        }
    }

    /// Check whether the deadline has passed.
    ///
    /// # Errors
    ///
    /// Returns `PolicyError::EngineTimeout` if the elapsed time exceeds
    /// the configured timeout.
    pub fn check(&self) -> Result<(), PolicyError> {
        let elapsed = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if elapsed > self.timeout_ms {
            return Err(PolicyError::EngineTimeout {
                timeout_ms: self.timeout_ms,
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    #[must_use]
    pub const fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn within_deadline_passes() {
        let deadline = EvaluationDeadline::new(1000);
        assert!(deadline.check().is_ok());
    }

    #[test]
    fn past_deadline_denied() {
        let deadline = EvaluationDeadline::new(1);
        thread::sleep(Duration::from_millis(10));
        let result = deadline.check();
        assert!(matches!(result, Err(PolicyError::EngineTimeout { .. })));
    }
}
