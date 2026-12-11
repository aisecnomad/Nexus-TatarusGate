//! Matches confidential terms on traffic copies inside the compliance domain
//! (`DAT-057..062`). The compliance worker owns this list and its isolated
//! store. Its authenticated input must come from an independently authorized
//! copy route. Request enforcement uses [`crate::ComplianceList`] directly.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{Clock, Sha256Digest, UnixMillis};

use crate::domains::{ComplianceListError, ListFreshness, contains_word_boundary};
use crate::normalize::normalize_for_screening;

/// A minimized event for the isolated compliance store.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurveillanceAlert {
    /// Opaque, stable identifier carried by the authenticated traffic copy.
    pub copy_id: Sha256Digest,
    /// Opaque identifier assigned by compliance. Use a random identifier
    /// independent of the term.
    pub entry_id: Sha256Digest,
    /// Time at which the isolated worker matched the copy.
    pub observed_at: UnixMillis,
}

impl fmt::Debug for SurveillanceAlert {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SurveillanceAlert { .. }")
    }
}

/// Failures from the compliance worker. Error messages carry metadata only.
#[derive(Debug, thiserror::Error)]
pub enum SurveillanceError {
    /// The watch-list snapshot is stale or from the future.
    #[error(transparent)]
    Snapshot(#[from] ComplianceListError),
    /// The control room's isolated store cannot safely commit the event batch.
    #[error("compliance surveillance store unavailable")]
    StoreUnavailable,
}

/// Writable endpoint for the control room's isolated store.
pub trait SurveillanceStore {
    /// Commits a match batch atomically. Implementations deduplicate
    /// `(copy_id, entry_id)` on retry and encrypt the batch under the
    /// control room's custody.
    ///
    /// # Errors
    /// Returns [`SurveillanceError::StoreUnavailable`] on storage failure.
    fn record(&mut self, alerts: &[SurveillanceAlert]) -> Result<(), SurveillanceError>;
}

/// Confidential terms loaded by the isolated worker.
pub struct WatchList {
    freshness: ListFreshness,
    terms: BTreeMap<Sha256Digest, String>,
}

impl WatchList {
    /// Creates a snapshot with the supplied synchronization time and maximum age.
    #[must_use]
    pub const fn new(synced_at: UnixMillis, max_age: Duration) -> Self {
        Self {
            freshness: ListFreshness::new(synced_at, max_age),
            terms: BTreeMap::new(),
        }
    }

    /// Registers a normalized term by its opaque compliance identifier.
    /// Returns false for a term that normalizes to empty.
    pub fn add(&mut self, entry_id: Sha256Digest, term: &str) -> bool {
        let normalized = normalize_for_screening(term).text;
        if normalized.trim().is_empty() {
            return false;
        }
        self.terms.insert(entry_id, normalized);
        true
    }

    /// Screens an authorized traffic copy and delivers opaque matches only to
    /// the isolated store. The worker calls this outside request handling.
    ///
    /// # Errors
    /// Reports an invalid list snapshot or an isolated store failure to the worker.
    pub fn screen_copy(
        &self,
        clock: &dyn Clock,
        copy_id: Sha256Digest,
        copied_text: &str,
        store: &mut impl SurveillanceStore,
    ) -> Result<(), SurveillanceError> {
        let observed_at = clock.now();
        self.freshness.check_at(observed_at)?;
        if self.terms.is_empty() {
            return Ok(());
        }
        let normalized = normalize_for_screening(copied_text);
        let alerts: Vec<_> = self
            .terms
            .iter()
            .filter(|(_, term)| contains_word_boundary(&normalized.text, term))
            .map(|(&entry_id, _)| SurveillanceAlert {
                copy_id,
                entry_id,
                observed_at,
            })
            .collect();
        if !alerts.is_empty() {
            store.record(&alerts)?;
        }
        Ok(())
    }
}
