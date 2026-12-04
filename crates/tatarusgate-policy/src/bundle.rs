use crate::error::PolicyError;

/// A versioned policy bundle with anti-rollback protection.
///
/// Policy bundles are versioned with a monotonically increasing version
/// number. A bundle with a version lower than the currently active version
/// is rejected, preventing an attacker who compromises policy administration
/// from rolling back to a weaker policy set.
#[derive(Debug)]
pub struct PolicyBundleManager {
    active_version: u64,
}

impl PolicyBundleManager {
    #[must_use]
    pub const fn new(initial_version: u64) -> Self {
        Self {
            active_version: initial_version,
        }
    }

    #[must_use]
    pub const fn active_version(&self) -> u64 {
        self.active_version
    }

    /// Accept a new policy bundle version.
    ///
    /// # Errors
    ///
    /// Returns `PolicyError::BundleRollback` if the offered version is
    /// less than or equal to the currently active version.
    pub const fn accept_version(&mut self, version: u64) -> Result<(), PolicyError> {
        if version <= self.active_version {
            return Err(PolicyError::BundleRollback {
                current: self.active_version,
                received: version,
            });
        }
        self.active_version = version;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn accepts_higher_version() {
        let mut mgr = PolicyBundleManager::new(1);
        assert!(mgr.accept_version(2).is_ok());
        assert_eq!(mgr.active_version(), 2);
    }

    #[test]
    fn rejects_same_version() {
        let mut mgr = PolicyBundleManager::new(5);
        let result = mgr.accept_version(5);
        assert!(matches!(result, Err(PolicyError::BundleRollback { .. })));
    }

    #[test]
    fn rejects_lower_version() {
        let mut mgr = PolicyBundleManager::new(10);
        let result = mgr.accept_version(3);
        assert!(matches!(
            result,
            Err(PolicyError::BundleRollback {
                current: 10,
                received: 3
            })
        ));
        assert_eq!(mgr.active_version(), 10);
    }

    #[test]
    fn sequential_upgrades_work() {
        let mut mgr = PolicyBundleManager::new(0);
        for v in 1..=5 {
            assert!(mgr.accept_version(v).is_ok());
        }
        assert_eq!(mgr.active_version(), 5);
    }

    #[test]
    fn rollback_after_upgrade_rejected() {
        let mut mgr = PolicyBundleManager::new(1);
        assert!(mgr.accept_version(10).is_ok());
        let result = mgr.accept_version(5);
        assert!(matches!(
            result,
            Err(PolicyError::BundleRollback {
                current: 10,
                received: 5
            })
        ));
    }
}
