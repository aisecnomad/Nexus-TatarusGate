//! Data zone labelling for content the agent assembles.
//!
//! The adapter can label what the agent assembles itself, such as a
//! retrieved document placed in a prompt. Its label can lower a zone
//! and never raise one, because code in the agent's process can change
//! it.

use serde::{Deserialize, Serialize};
use tatarus_core::DataZone;

/// A content label assigned by the middleware adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentLabel {
    /// The zone assigned to this content.
    zone: DataZone,
    /// A short description of the content's origin.
    origin: String,
}

impl ContentLabel {
    /// Creates a new content label.
    #[must_use]
    pub fn new(zone: DataZone, origin: String) -> Self {
        Self { zone, origin }
    }

    /// The assigned zone.
    #[must_use]
    pub fn zone(&self) -> DataZone {
        self.zone
    }

    /// The origin description.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }
}

/// Errors from labelling.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LabelError {
    /// Cannot raise a zone (only lowering is allowed).
    #[error("cannot raise zone from {current} to {requested}: adapter may only lower zones")]
    CannotRaiseZone {
        /// The current zone.
        current: u8,
        /// The requested (higher-trust) zone.
        requested: u8,
    },
}

/// Labels content, enforcing the invariant that the adapter can only
/// lower (increase the number of) a zone, never raise one.
///
/// # Errors
///
/// Returns [`LabelError`] if the new zone is more trusted than the
/// current one.
pub fn label_content(
    current_zone: DataZone,
    new_zone: DataZone,
    origin: String,
) -> Result<ContentLabel, LabelError> {
    // DataZone is ordered by distrust: Zone1 < Zone2 < Zone3.
    // "Lowering" means making LESS trusted = higher number.
    // We reject attempts to RAISE trust (lower number).
    if new_zone < current_zone {
        return Err(LabelError::CannotRaiseZone {
            current: current_zone.as_number(),
            requested: new_zone.as_number(),
        });
    }
    Ok(ContentLabel::new(new_zone, origin))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowering_zone_is_allowed() {
        let label = label_content(DataZone::Zone1, DataZone::Zone3, "retrieved doc".into());
        assert!(label.is_ok());
        assert_eq!(label.expect("valid").zone(), DataZone::Zone3);
    }

    #[test]
    fn same_zone_is_allowed() {
        let label = label_content(DataZone::Zone2, DataZone::Zone2, "same".into());
        assert!(label.is_ok());
    }

    #[test]
    fn raising_zone_is_rejected() {
        let err = label_content(DataZone::Zone3, DataZone::Zone1, "attempt".into()).unwrap_err();
        assert!(matches!(
            err,
            LabelError::CannotRaiseZone {
                current: 3,
                requested: 1,
            }
        ));
    }

    #[test]
    fn zone2_to_zone1_is_rejected() {
        let err = label_content(DataZone::Zone2, DataZone::Zone1, "attempt".into()).unwrap_err();
        assert!(matches!(
            err,
            LabelError::CannotRaiseZone {
                current: 2,
                requested: 1,
            }
        ));
    }

    #[test]
    fn label_captures_origin() {
        let label = label_content(DataZone::Zone1, DataZone::Zone3, "user upload".into())
            .expect("valid");
        assert_eq!(label.origin(), "user upload");
    }
}
