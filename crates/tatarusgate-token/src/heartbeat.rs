/// Monitors the freshness of revocation data via signed heartbeats.
///
/// When the revocation service goes stale (no fresh heartbeat within the
/// deadline), enforcement degrades according to a ladder:
/// - Fresh: normal operation
/// - Warning: log, continue enforcing
/// - Degraded: deny all new requests (fail-closed)
///
/// An enforcement point that continues operating normally without fresh
/// revocation data is a security violation (CWE-311).
#[derive(Debug)]
#[allow(clippy::struct_field_names)]
pub struct HeartbeatMonitor {
    last_heartbeat_secs: u64,
    warning_threshold_secs: u64,
    degraded_threshold_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshnessLevel {
    Fresh,
    Warning,
    Degraded,
}

impl HeartbeatMonitor {
    #[must_use]
    pub const fn new(
        initial_heartbeat_secs: u64,
        warning_threshold_secs: u64,
        degraded_threshold_secs: u64,
    ) -> Self {
        Self {
            last_heartbeat_secs: initial_heartbeat_secs,
            warning_threshold_secs,
            degraded_threshold_secs,
        }
    }

    pub const fn record_heartbeat(&mut self, timestamp_secs: u64) {
        if timestamp_secs > self.last_heartbeat_secs {
            self.last_heartbeat_secs = timestamp_secs;
        }
    }

    #[must_use]
    pub const fn freshness(&self, now_secs: u64) -> FreshnessLevel {
        let age = now_secs.saturating_sub(self.last_heartbeat_secs);
        if age >= self.degraded_threshold_secs {
            FreshnessLevel::Degraded
        } else if age >= self.warning_threshold_secs {
            FreshnessLevel::Warning
        } else {
            FreshnessLevel::Fresh
        }
    }

    #[must_use]
    pub const fn last_heartbeat(&self) -> u64 {
        self.last_heartbeat_secs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_within_threshold() {
        let monitor = HeartbeatMonitor::new(1000, 30, 60);
        assert_eq!(monitor.freshness(1010), FreshnessLevel::Fresh);
    }

    #[test]
    fn warning_at_threshold() {
        let monitor = HeartbeatMonitor::new(1000, 30, 60);
        assert_eq!(monitor.freshness(1030), FreshnessLevel::Warning);
    }

    #[test]
    fn degraded_past_threshold() {
        let monitor = HeartbeatMonitor::new(1000, 30, 60);
        assert_eq!(monitor.freshness(1060), FreshnessLevel::Degraded);
    }

    #[test]
    fn heartbeat_resets_freshness() {
        let mut monitor = HeartbeatMonitor::new(1000, 30, 60);
        assert_eq!(monitor.freshness(1050), FreshnessLevel::Warning);
        monitor.record_heartbeat(1050);
        assert_eq!(monitor.freshness(1050), FreshnessLevel::Fresh);
    }

    #[test]
    fn stale_heartbeat_ignored() {
        let mut monitor = HeartbeatMonitor::new(1000, 30, 60);
        monitor.record_heartbeat(999);
        assert_eq!(monitor.last_heartbeat(), 1000);
    }
}
