use crate::error::PolicyError;

/// Tracks the health of the policy evaluation engine.
///
/// When the engine is unhealthy (unreachable, crashed, misconfigured),
/// all evaluations must deny. There is no fallback-to-permit when the
/// engine is unavailable — that would open a window where every request
/// is accepted.
#[derive(Debug)]
pub struct EngineHealthCheck {
    healthy: bool,
    last_check_secs: u64,
    check_interval_secs: u64,
}

impl EngineHealthCheck {
    #[must_use]
    pub const fn new(check_interval_secs: u64) -> Self {
        Self {
            healthy: true,
            last_check_secs: 0,
            check_interval_secs,
        }
    }

    pub const fn mark_healthy(&mut self, now_secs: u64) {
        self.healthy = true;
        self.last_check_secs = now_secs;
    }

    pub const fn mark_unhealthy(&mut self, now_secs: u64) {
        self.healthy = false;
        self.last_check_secs = now_secs;
    }

    /// Check whether evaluation should proceed.
    ///
    /// # Errors
    ///
    /// Returns `PolicyError::EngineUnavailable` if the engine is marked
    /// unhealthy or the last health check is stale.
    pub fn gate(&self, now_secs: u64) -> Result<(), PolicyError> {
        if !self.healthy {
            return Err(PolicyError::EngineUnavailable {
                reason: "engine marked unhealthy".into(),
            });
        }

        let age = now_secs.saturating_sub(self.last_check_secs);
        if age > self.check_interval_secs {
            return Err(PolicyError::EngineUnavailable {
                reason: format!(
                    "last health check {age}s ago exceeds interval {}s",
                    self.check_interval_secs
                ),
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_engine_passes() {
        let mut check = EngineHealthCheck::new(30);
        check.mark_healthy(1000);
        assert!(check.gate(1010).is_ok());
    }

    #[test]
    fn unhealthy_engine_denied() {
        let mut check = EngineHealthCheck::new(30);
        check.mark_unhealthy(1000);
        assert!(check.gate(1010).is_err());
    }

    #[test]
    fn stale_check_denied() {
        let mut check = EngineHealthCheck::new(30);
        check.mark_healthy(1000);
        assert!(check.gate(1050).is_err());
    }

    #[test]
    fn recovery_after_unhealthy() {
        let mut check = EngineHealthCheck::new(30);
        check.mark_unhealthy(1000);
        assert!(check.gate(1010).is_err());
        check.mark_healthy(1010);
        assert!(check.gate(1020).is_ok());
    }
}
