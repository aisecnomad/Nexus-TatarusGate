//! Finite resource plans for complete, independently reverified read-only audits.
//! Reservations account conservatively for encoded/typed/index overlap, not total RSS.

use anyhow::{Result, ensure};
use serde::{Deserialize, de::DeserializeOwned};
use std::io::Read;
use std::path::Path;
use tatarus_canon::{Limits, parse_as};
use tatarus_revocation_state::local_file;
use tatarus_wal::{SCAN_ALLOCATION_FACTOR, SCAN_FIXED_BYTES};

const MIB: usize = 1024 * 1024;
const MAX_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_COMPONENT_BYTES: usize = 256 * MIB;
const MAX_RECEIPT_EVENTS: usize = 1_000_000;
const MAX_DEADLINE_MS: u64 = 30 * 60 * 1_000;

/// Every explicit plan field is required; misspellings are refused.
#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CapacityPlan {
    pub(crate) memory_bytes: usize,
    pub(crate) receipt_stream_bytes: usize,
    pub(crate) receipt_events: usize,
    pub(crate) output_bytes: usize,
}
impl CapacityPlan {
    pub(crate) fn resolve(plan: Option<Self>, copies: u64, deadline_ms: u64) -> Result<Self> {
        let explicit = plan.is_some();
        let plan = plan.unwrap_or(Self {
            memory_bytes: 512 * MIB,
            receipt_stream_bytes: 16 * MIB,
            receipt_events: 10_000,
            output_bytes: 16 * MIB,
        });
        ensure!(
            plan.memory_bytes >= SCAN_FIXED_BYTES
                && u64::try_from(plan.memory_bytes)? <= MAX_MEMORY_BYTES
                && (1..=MAX_COMPONENT_BYTES).contains(&plan.receipt_stream_bytes)
                && (1..=MAX_COMPONENT_BYTES).contains(&plan.output_bytes)
                && (1..=MAX_RECEIPT_EVENTS).contains(&plan.receipt_events),
            "invalid audit plan: memory <= 4 GiB, stream/output <= 256 MiB, events <= 1,000,000"
        );
        let copy_bytes = usize::try_from(copies)
            .ok()
            .and_then(|n| n.checked_mul(512));
        ensure!(
            copies > 0 && copy_bytes.is_some_and(|bytes| bytes <= plan.memory_bytes),
            "copy count exceeds the planned minimum index reservation"
        );
        ensure!(
            explicit || copies <= 10_000,
            "more than 10,000 copies requires capacity_plan"
        );
        ensure!(
            (1..=if explicit { MAX_DEADLINE_MS } else { 120_000 }).contains(&deadline_ms),
            "invalid audit deadline"
        );
        Ok(plan)
    }

    /// Preserve the default parser's node ceiling and scale only with a larger
    /// explicit byte allowance. Each JSON value consumes memory before typing.
    pub(crate) fn stream_limits(&self) -> Limits {
        let byte_limit = (self.receipt_stream_bytes / 44).clamp(1_000_000, 6_000_000);
        let event_limit = self.receipt_events.saturating_mul(1024);
        Limits::new(self.receipt_stream_bytes, 32, byte_limit.min(event_limit))
    }

    /// Reserve the opened stream's parse/typed/ledger overlap before reading or decoding.
    /// A file that changes size during the bounded read is refused.
    pub(crate) fn receipts<T: DeserializeOwned>(&self, path: &Path) -> Result<(Vec<T>, usize)> {
        let file = local_file::open_trusted_read(path)?;
        let length = usize::try_from(file.metadata()?.len())?;
        ensure!(
            length <= self.receipt_stream_bytes,
            "receipt stream exceeds its byte limit"
        );
        let reserved = length
            .checked_mul(SCAN_ALLOCATION_FACTOR)
            .filter(|bytes| {
                bytes
                    .checked_add(SCAN_FIXED_BYTES)
                    .is_some_and(|total| total <= self.memory_bytes)
            })
            .ok_or_else(|| {
                anyhow::anyhow!("receipt stream exceeds the audit memory reservation")
            })?;
        let mut bytes = Vec::new();
        file.take(u64::try_from(length)?.saturating_add(1))
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() == length,
            "receipt stream changed while being read"
        );
        let events: Vec<T> = parse_as(&bytes, &self.stream_limits())?;
        ensure!(
            events.len() <= self.receipt_events,
            "receipt stream exceeds its event limit"
        );
        Ok((events, reserved))
    }
    pub(crate) fn remaining(&self, reserved: usize) -> Result<usize> {
        self.memory_bytes
            .checked_sub(reserved)
            .filter(|bytes| *bytes >= SCAN_FIXED_BYTES)
            .ok_or_else(|| anyhow::anyhow!("audit exceeds its memory reservation"))
    }
    /// Reserve complete report/export encoding before any potentially quadratic join.
    pub(crate) fn output_limit(&self, reserved: usize) -> Result<usize> {
        let spare = self
            .memory_bytes
            .checked_sub(reserved)
            .ok_or_else(|| anyhow::anyhow!("audit exceeds its memory reservation"))?;
        let limit = self.output_bytes.min(spare / SCAN_ALLOCATION_FACTOR);
        ensure!(limit > 0, "no audit output reservation remains");
        Ok(limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn explicit() -> CapacityPlan {
        CapacityPlan {
            memory_bytes: 1024 * MIB,
            receipt_stream_bytes: 64 * MIB,
            receipt_events: 50_000,
            output_bytes: 64 * MIB,
        }
    }
    #[test]
    fn larger_counts_and_deadlines_require_a_finite_explicit_plan() {
        assert!(CapacityPlan::resolve(None, 10_001, 120_000).is_err());
        assert!(CapacityPlan::resolve(None, 10, 120_001).is_err());
        assert!(CapacityPlan::resolve(Some(explicit()), 130_000, 600_000).is_ok());
        let mut bad = explicit();
        bad.memory_bytes = SCAN_FIXED_BYTES - 1;
        assert!(CapacityPlan::resolve(Some(bad), 10, 1000).is_err());
        assert!(CapacityPlan::resolve(Some(explicit()), u64::MAX, 1000).is_err());
        assert!(CapacityPlan::resolve(Some(explicit()), 1, MAX_DEADLINE_MS + 1).is_err());
    }
    #[test]
    fn an_explicit_plan_accepts_more_receipt_events_without_discarding_any() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.json");
        let input = vec![7_u64; 10_001];
        std::fs::write(&path, serde_json::to_vec(&input)?)?;
        let (events, _): (Vec<u64>, _) = explicit().receipts(&path)?;
        assert_eq!(events, input);
        let legacy = CapacityPlan::resolve(None, 1, 1000)?;
        assert!(legacy.receipts::<u64>(&path).is_err());
        Ok(())
    }

    #[test]
    fn stream_nodes_respect_both_byte_and_event_ceilings() {
        let mut plan = explicit();
        plan.receipt_stream_bytes = MAX_COMPONENT_BYTES;
        plan.receipt_events = MAX_RECEIPT_EVENTS;
        assert_eq!(plan.stream_limits().max_nodes, 6_000_000);
        plan.receipt_events = 1;
        assert_eq!(plan.stream_limits().max_nodes, 1024);
    }

    #[test]
    fn receipt_bytes_are_reserved_before_decode_and_events_remain_bounded() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("receipts.json");
        std::fs::write(&path, b"[1,2]")?;
        let plan = explicit();
        let (events, reserved): (Vec<u64>, _) = plan.receipts(&path)?;
        assert_eq!(events, vec![1, 2]);
        assert_eq!(reserved, 5 * SCAN_ALLOCATION_FACTOR);
        let mut small = plan;
        small.receipt_events = 1;
        assert!(small.receipts::<u64>(&path).is_err());
        small.receipt_stream_bytes = 1;
        assert!(small.receipts::<u64>(&path).is_err());
        small.receipt_stream_bytes = 64;
        small.memory_bytes = SCAN_FIXED_BYTES;
        assert!(small.receipts::<u64>(&path).is_err());
        assert!(plan.output_limit(plan.memory_bytes).is_err());
        Ok(())
    }
}
