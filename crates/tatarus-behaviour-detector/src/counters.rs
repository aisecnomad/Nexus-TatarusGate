//! Per-tree call counters for the behaviour detector.

use std::collections::BTreeMap;
use std::time::Duration;

use tatarus_core::{BackendName, Sha256Digest, SpiffeId, ToolName, UnixMillis};

/// One call presented to the detector.
pub struct CallRecord {
    /// The tree (agent session) making the call.
    pub tree_id: SpiffeId,
    /// The backend owning the tool, when known. Prevents same-named tools on
    /// distinct backends from colliding in consecutive-repetition counters.
    pub backend: Option<BackendName>,
    /// The tool being called.
    pub tool_name: ToolName,
    /// A digest of (backend, tool_name, canonical_arguments), used for loop detection.
    /// Two calls with the same signature are the same operation repeated.
    pub call_signature: Sha256Digest,
}

/// The running state the detector keeps for one tree.
///
/// Stored outside this crate — in the state store or in a volatile cache —
/// and handed in on each call. The detector never reads the store itself.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeCounters {
    /// Total calls made by this tree, including denied ones.
    pub total_calls: u64,
    /// Timestamps of recent calls, used for the sliding frequency window.
    /// Each check drains entries older than the longest retained window.
    pub recent_timestamps: Vec<UnixMillis>,
    /// The backend owning `last_tool`, when provided by the caller.
    pub last_backend: Option<BackendName>,
    /// The name of the last tool called, and how many consecutive times.
    pub last_tool: Option<(ToolName, u64)>,
    /// How many times each (tool, arguments) signature has been seen.
    /// Bounded by `max_calls_per_tree`.
    pub call_signatures: BTreeMap<Sha256Digest, u64>,
    /// How many calls are currently in flight (started but not completed).
    pub in_flight: u32,
    /// Window timestamps to keep whatever the profile of one check allows.
    retain_window: usize,
    /// Minimum duration of history when a tree can change profiles.
    retain_window_ms: u64,
}

impl TreeCounters {
    /// A fresh counter set for a new tree.
    #[must_use]
    pub fn new() -> Self {
        Self {
            total_calls: 0,
            recent_timestamps: Vec::new(),
            last_backend: None,
            last_tool: None,
            call_signatures: BTreeMap::new(),
            in_flight: 0,
            retain_window: 0,
            retain_window_ms: 0,
        }
    }

    /// A fresh counter set for a tree whose calls may be checked against
    /// different profiles. Keep the largest limit and the longest duration
    /// independently, even when they come from different profiles.
    #[must_use]
    pub fn retaining(largest_window_limit: u64, longest_window_ms: u64) -> Self {
        Self {
            retain_window_ms: longest_window_ms,
            retain_window: usize::try_from(largest_window_limit)
                .unwrap_or(usize::MAX)
                .saturating_add(1),
            ..Self::new()
        }
    }

    pub(crate) const fn retain_window(&self) -> usize {
        self.retain_window
    }

    /// Checks structural consistency of deserialized counters against general
    /// memory bounds (`65_536`) before restoring persisted detector state.
    #[must_use]
    pub fn is_consistent(&self) -> bool {
        self.is_consistent_for(65_536, 65_536, 65_536)
    }

    /// Checks structural consistency of deserialized counters against the
    /// active monitor's exact window, retain-floor, and signature bounds.
    #[must_use]
    pub fn is_consistent_for(
        &self,
        max_retain_window: usize,
        max_window_timestamps: usize,
        max_signatures: usize,
    ) -> bool {
        if self.retain_window > max_retain_window
            || self.recent_timestamps.len() > max_window_timestamps
            || self.call_signatures.len() > max_signatures
        {
            return false;
        }
        match &self.last_tool {
            Some((_, count)) => {
                if *count == 0 {
                    return false;
                }
            }
            None => {
                if self.last_backend.is_some()
                    || self.total_calls != 0
                    || self.in_flight != 0
                    || !self.recent_timestamps.is_empty()
                    || !self.call_signatures.is_empty()
                {
                    return false;
                }
            }
        }
        let Some(signature_sum) = self.call_signatures.values().try_fold(0_u64, |sum, count| {
            if *count == 0 {
                None
            } else {
                sum.checked_add(*count)
            }
        }) else {
            return false;
        };
        signature_sum <= self.total_calls
    }

    /// Records a call timestamp in tests.
    #[cfg(test)]
    pub(crate) fn record_call(&mut self, now: UnixMillis) {
        self.recent_timestamps.push(now);
    }

    /// Count retained attempts in this window without discarding the history
    /// needed to check another duration.
    #[must_use]
    pub fn calls_in_window(&self, now: UnixMillis, window_ms: u64) -> u64 {
        let cutoff = now.minus(Duration::from_millis(window_ms));
        let count = self
            .recent_timestamps
            .iter()
            .filter(|ts| **ts >= cutoff)
            .count();
        u64::try_from(count).unwrap_or(u64::MAX)
    }

    /// Prunes expired window entries first, records `now` while capping
    /// retained timestamps to `max_retained` (keeping the newest timestamps so
    /// an ongoing retry storm continues advancing the frequency window without
    /// unbounded `Vec` growth), and returns the in-window count.
    pub(crate) fn record_and_count_window(
        &mut self,
        now: UnixMillis,
        window_ms: u64,
        max_retained: usize,
    ) -> u64 {
        let cutoff = now.minus(Duration::from_millis(window_ms.max(self.retain_window_ms)));
        self.recent_timestamps.retain(|ts| *ts >= cutoff);
        let cap = max_retained.max(1);
        if self.recent_timestamps.len() >= cap {
            let excess = self
                .recent_timestamps
                .len()
                .saturating_sub(cap.saturating_sub(1));
            self.recent_timestamps.drain(..excess);
        }
        self.recent_timestamps.push(now);
        if window_ms < self.retain_window_ms {
            self.calls_in_window(now, window_ms)
        } else {
            u64::try_from(self.recent_timestamps.len()).unwrap_or(u64::MAX)
        }
    }

    /// Records a tool call and returns the consecutive-repetition count.
    pub(crate) fn record_tool(&mut self, backend: Option<&BackendName>, tool: &ToolName) -> u64 {
        match &mut self.last_tool {
            Some((last, count)) if self.last_backend.as_ref() == backend && last == tool => {
                *count = count.saturating_add(1);
                *count
            }
            other => {
                self.last_backend = backend.cloned();
                *other = Some((tool.clone(), 1));
                1
            }
        }
    }

    /// Previews what the call signature count would be without mutating
    /// `call_signatures`, returning `u64::MAX` if inserting a new key would
    /// exceed `max_signatures`.
    #[must_use]
    pub(crate) fn preview_call_signature_bounded(
        &self,
        signature: &Sha256Digest,
        max_signatures: usize,
    ) -> u64 {
        if let Some(&count) = self.call_signatures.get(signature) {
            return count.saturating_add(1);
        }
        if self.call_signatures.len() >= max_signatures.max(1) {
            return u64::MAX;
        }
        1
    }

    /// Records a call signature and returns how many times it has been seen,
    /// refusing to grow `call_signatures` past `max_signatures` distinct keys.
    pub(crate) fn record_call_signature_bounded(
        &mut self,
        signature: &Sha256Digest,
        max_signatures: usize,
    ) -> u64 {
        if let Some(count) = self.call_signatures.get_mut(signature) {
            *count = count.saturating_add(1);
            return *count;
        }
        if self.call_signatures.len() >= max_signatures.max(1) {
            return u64::MAX;
        }
        self.call_signatures.insert(*signature, 1);
        1
    }

    #[cfg(test)]
    fn record_call_signature(&mut self, signature: &Sha256Digest) -> u64 {
        self.record_call_signature_bounded(signature, usize::MAX)
    }
}

impl Default for TreeCounters {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tool(name: &str) -> ToolName {
        ToolName::parse(name).unwrap()
    }

    fn digest(n: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([n; 32])
    }

    #[test]
    fn sliding_window_drains_old_entries() {
        let mut c = TreeCounters::new();
        c.record_call(UnixMillis(1_000));
        c.record_call(UnixMillis(5_000));
        c.record_call(UnixMillis(9_500));

        // 5-second window from t=10000: only t=5000 and t=9500 are in range.
        assert_eq!(c.calls_in_window(UnixMillis(10_000), 5_000), 2);
        assert_eq!(c.record_and_count_window(UnixMillis(10_000), 5_000, 64), 3);
        assert_eq!(c.recent_timestamps.len(), 3);
    }

    #[test]
    fn tool_repetition_resets_on_different_tool() {
        let mut c = TreeCounters::new();
        assert_eq!(c.record_tool(None, &tool("read")), 1);
        assert_eq!(c.record_tool(None, &tool("read")), 2);
        assert_eq!(c.record_tool(None, &tool("read")), 3);
        assert_eq!(c.record_tool(None, &tool("write")), 1);
        assert_eq!(c.record_tool(None, &tool("read")), 1);
        let alpha = BackendName::parse("alpha").unwrap();
        let beta = BackendName::parse("beta").unwrap();
        assert_eq!(c.record_tool(Some(&alpha), &tool("read")), 1);
        assert_eq!(c.record_tool(Some(&alpha), &tool("read")), 2);
        assert_eq!(c.record_tool(Some(&beta), &tool("read")), 1);
    }

    #[test]
    fn call_signature_counts_accumulate() {
        let mut c = TreeCounters::new();
        let d = digest(1);
        assert_eq!(c.record_call_signature(&d), 1);
        assert_eq!(c.record_call_signature(&d), 2);
        assert_eq!(c.record_call_signature(&digest(2)), 1);
        assert_eq!(c.record_call_signature(&d), 3);
    }

    #[test]
    fn is_consistent_rejects_active_counters_when_last_tool_is_none() {
        let fresh = TreeCounters::new();
        assert!(fresh.is_consistent());

        let mut ghost_in_flight = fresh.clone();
        ghost_in_flight.in_flight = 1;
        assert!(!ghost_in_flight.is_consistent());

        let mut ghost_timestamps = fresh;
        ghost_timestamps.record_call(UnixMillis(1_000));
        assert!(!ghost_timestamps.is_consistent());
    }
}
