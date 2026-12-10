//! How much content is looked at (`DAT-017` fails closed on every limit).
//!
//! Content over a limit is not skipped and not truncated: it is refused. A
//! limit that let the rest through unexamined would be the first thing an
//! attacker's request exceeded.

use thiserror::Error;

/// The largest value [`Limits::new`] accepts for the byte budget: the most
/// the scanners of `tatarus-inspection` will normalise in one pass.
pub const MAX_BYTES_CEILING: usize = tatarus_inspection::MAX_NORMALIZE_BYTES;

/// The deepest nesting [`Limits::new`] accepts.
pub const MAX_DEPTH_CEILING: usize = 128;

/// The largest node and finding counts [`Limits::new`] accepts.
pub const MAX_COUNT_CEILING: usize = 1_000_000;

/// Why a set of limits was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LimitsError {
    /// A limit is zero, so nothing could pass.
    #[error("every limit must be at least 1")]
    Zero,
    /// A limit is above its ceiling.
    #[error("a limit is above its ceiling")]
    AboveCeiling,
}

/// The bounds on the content one call looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    max_bytes: usize,
    max_depth: usize,
    max_nodes: usize,
    max_findings: usize,
}

impl Limits {
    /// 1 MiB of text, 64 levels of nesting, 100,000 JSON values and 50,000
    /// findings.
    pub const DEFAULT: Self = Self {
        max_bytes: 1024 * 1024,
        max_depth: 64,
        max_nodes: 100_000,
        max_findings: 50_000,
    };

    /// Builds limits.
    ///
    /// # Errors
    /// [`LimitsError::Zero`] for a limit of zero and
    /// [`LimitsError::AboveCeiling`] for one above its ceiling.
    pub const fn new(
        max_bytes: usize,
        max_depth: usize,
        max_nodes: usize,
        max_findings: usize,
    ) -> Result<Self, LimitsError> {
        if max_bytes == 0 || max_depth == 0 || max_nodes == 0 || max_findings == 0 {
            return Err(LimitsError::Zero);
        }
        if max_bytes > MAX_BYTES_CEILING
            || max_depth > MAX_DEPTH_CEILING
            || max_nodes > MAX_COUNT_CEILING
            || max_findings > MAX_COUNT_CEILING
        {
            return Err(LimitsError::AboveCeiling);
        }
        Ok(Self {
            max_bytes,
            max_depth,
            max_nodes,
            max_findings,
        })
    }

    /// The most bytes of text (keys, strings and numbers together, and the
    /// serialised form) one call looks at.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// The deepest nesting of arrays and objects.
    #[must_use]
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// The most JSON values (a key, a string, a number, an array or an
    /// object each count one).
    #[must_use]
    pub const fn max_nodes(&self) -> usize {
        self.max_nodes
    }

    /// The most findings one call acts on.
    #[must_use]
    pub const fn max_findings(&self) -> usize {
        self.max_findings
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_inside_every_ceiling() {
        let d = Limits::DEFAULT;
        assert!(
            Limits::new(
                d.max_bytes(),
                d.max_depth(),
                d.max_nodes(),
                d.max_findings()
            )
            .is_ok()
        );
        assert_eq!(Limits::default(), Limits::DEFAULT);
    }

    #[test]
    fn the_defaults_are_the_numbers_the_documentation_gives() {
        // Pinned, because every integration test that sets its own limits
        // leaves the default ones unused.
        let d = Limits::DEFAULT;
        assert_eq!(d.max_bytes(), 1024 * 1024);
        assert_eq!(d.max_depth(), 64);
        assert_eq!(d.max_nodes(), 100_000);
        assert_eq!(d.max_findings(), 50_000);
    }

    #[test]
    fn a_zero_limit_is_refused() {
        assert_eq!(Limits::new(0, 1, 1, 1), Err(LimitsError::Zero));
        assert_eq!(Limits::new(1, 0, 1, 1), Err(LimitsError::Zero));
        assert_eq!(Limits::new(1, 1, 0, 1), Err(LimitsError::Zero));
        assert_eq!(Limits::new(1, 1, 1, 0), Err(LimitsError::Zero));
    }

    #[test]
    fn a_limit_above_its_ceiling_is_refused() {
        assert_eq!(
            Limits::new(MAX_BYTES_CEILING + 1, 1, 1, 1),
            Err(LimitsError::AboveCeiling)
        );
        assert_eq!(
            Limits::new(1, MAX_DEPTH_CEILING + 1, 1, 1),
            Err(LimitsError::AboveCeiling)
        );
        assert_eq!(
            Limits::new(1, 1, MAX_COUNT_CEILING + 1, 1),
            Err(LimitsError::AboveCeiling)
        );
        assert_eq!(
            Limits::new(1, 1, 1, MAX_COUNT_CEILING + 1),
            Err(LimitsError::AboveCeiling)
        );
    }

    #[test]
    fn the_ceilings_themselves_are_allowed() {
        assert!(
            Limits::new(
                MAX_BYTES_CEILING,
                MAX_DEPTH_CEILING,
                MAX_COUNT_CEILING,
                MAX_COUNT_CEILING
            )
            .is_ok()
        );
    }
}
