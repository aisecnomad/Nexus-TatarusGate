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
use crate::normalize::{MAX_NORMALIZE_BYTES, normalize_for_screening};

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
    /// The complete copy could not be screened within the matcher bound.
    #[error("compliance surveillance copy exceeds the screening limit")]
    CopyTooLarge,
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
    /// Returns false without replacing the previous term when the input exceeds
    /// [`MAX_NORMALIZE_BYTES`] or normalizes to empty. Never enroll a prefix.
    #[must_use]
    pub fn add(&mut self, entry_id: Sha256Digest, term: &str) -> bool {
        if term.len() > MAX_NORMALIZE_BYTES {
            return false;
        }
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
    /// Reports an invalid list snapshot, an oversized copy or an isolated store failure.
    pub fn screen_copy(
        &self,
        clock: &dyn Clock,
        copy_id: Sha256Digest,
        copied_text: &str,
        store: &mut impl SurveillanceStore,
    ) -> Result<(), SurveillanceError> {
        let alerts = self.match_copy(clock, copy_id, copied_text)?;
        if !alerts.is_empty() {
            store.record(&alerts)?;
        }
        Ok(())
    }

    /// Produces opaque matches for the isolated worker's authorized subject
    /// association and durable delivery. No content leaves the matcher.
    ///
    /// # Errors
    /// Refuses a stale or future watch-list snapshot or an oversized copy.
    pub fn match_copy(
        &self,
        clock: &dyn Clock,
        copy_id: Sha256Digest,
        copied_text: &str,
    ) -> Result<Vec<SurveillanceAlert>, SurveillanceError> {
        self.match_copy_at(clock.now(), copy_id, copied_text)
    }

    /// Use the same trusted instant for copy authorization, list freshness
    /// and the event's retention period. Never take it from the message.
    ///
    /// # Errors
    /// Refuses a stale or future watch-list snapshot or an oversized copy.
    pub fn match_copy_at(
        &self,
        observed_at: UnixMillis,
        copy_id: Sha256Digest,
        copied_text: &str,
    ) -> Result<Vec<SurveillanceAlert>, SurveillanceError> {
        self.freshness.check_at(observed_at)?;
        if copied_text.len() > MAX_NORMALIZE_BYTES {
            return Err(SurveillanceError::CopyTooLarge);
        }
        if self.terms.is_empty() {
            return Ok(Vec::new());
        }
        let normalized = normalize_for_screening(copied_text);
        Ok(self
            .terms
            .iter()
            .filter(|(_, term)| contains_word_boundary(&normalized.text, term))
            .map(|(&entry_id, _)| SurveillanceAlert {
                copy_id,
                entry_id,
                observed_at,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tatarus_core::{ManualClock, Sha256Digest, UnixMillis};

    use super::{MAX_NORMALIZE_BYTES, SurveillanceError, WatchList};

    #[test]
    fn rejected_term_keeps_the_complete_prior_rule() {
        let now = UnixMillis::from_secs(1);
        let clock = ManualClock::new(now);
        let mut list = WatchList::new(now, Duration::from_secs(10));
        let rule = Sha256Digest::from_bytes([1; 32]);
        let copy = Sha256Digest::from_bytes([2; 32]);
        let original = "complete term";
        let at_limit = original.to_owned() + &" ".repeat(MAX_NORMALIZE_BYTES - original.len());
        assert!(list.add(rule, &at_limit));

        // The final two-byte character straddles the normalization boundary.
        // Accepting a prefix would silently replace the enrolled rule.
        let prefix = "prefix";
        let replacement =
            prefix.to_owned() + &" ".repeat(MAX_NORMALIZE_BYTES - prefix.len() - 1) + "é";
        assert_eq!(replacement.len(), MAX_NORMALIZE_BYTES + 1);
        assert!(!list.add(rule, &replacement));
        assert!(!list.add(rule, "  "));
        assert!(list.match_copy(&clock, copy, prefix).unwrap().is_empty());
        let hits = list.match_copy(&clock, copy, original).unwrap();
        let [hit] = hits.as_slice() else {
            panic!("expected one alert for the retained rule");
        };
        assert_eq!(hit.entry_id, rule);
        assert_eq!(hit.copy_id, copy);
    }

    #[test]
    fn oversized_copy_is_not_reported_as_screened() {
        let now = UnixMillis::from_secs(1);
        let clock = ManualClock::new(now);
        let list = WatchList::new(now, Duration::from_secs(10));
        let copy = "x".repeat(MAX_NORMALIZE_BYTES + 1);
        assert!(matches!(
            list.match_copy(&clock, Sha256Digest::from_bytes([1; 32]), &copy),
            Err(SurveillanceError::CopyTooLarge),
        ));
    }
}
