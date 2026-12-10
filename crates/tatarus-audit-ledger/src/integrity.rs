//! Offline, air-gapped audit log integrity verification.
//!
//! When the gateway is compromised, the audit log is the last line of
//! defence: it must be possible to verify that no entries were modified,
//! deleted, or reordered **without any network access to the gateway**.
//!
//! This module provides:
//!
//! - [`verify_append_only`]: checks a sequence of log entries for hash-chain
//!   integrity, sequence gaps, timestamp regressions, and duplicate sequence
//!   numbers.
//! - [`AirGappedVerifier`]: a stateful verifier that can process entries
//!   incrementally, verifying each against the running chain state.
//! - [`AppendOnlyProof`]: a certificate that a contiguous range of entries
//!   passed all integrity checks.
//!
//! # What a clean result means, and what it does not
//!
//! These checks are structural. They read the `entry_hash` and `prev_hash`
//! that the caller supplies and never see a receipt: nothing here recomputes
//! a hash from content or checks a signature. A clean result therefore says
//! that the supplied hashes link up, in order, with no gap, repeat or time
//! regression. It says nothing about whether each hash is the hash of the
//! receipt it stands for.
//!
//! So the entries must come from a verified chain: build each [`AuditEntry`]
//! from a receipt whose signature and canonical hash `chain.rs` has already
//! checked against trusted keys. Fed hashes straight from an untrusted store,
//! this module accepts a log in which a receipt was altered and its stored
//! hash left alone, and one that was rewritten end to end.
//!
//! Three more things a clean result does not show:
//!
//! - **The end of the log.** Entries removed from the tail leave a shorter
//!   chain that is still consistent. Only a head recorded somewhere else (a
//!   checkpoint, a countersignature) shows that.
//! - **The start of the log.** A range may begin anywhere. Compare
//!   [`TamperEvidence::first_sequence`] with 1, or start from
//!   [`AirGappedVerifier::from_checkpoint`].
//! - **Who made the proof.** [`AppendOnlyProof`] is a plain record with
//!   public fields that also deserialises. It records that this code ran on
//!   some entries; it is not a credential, and a party that is handed one
//!   cannot tell it from one typed by hand.
//!
//! # Security invariants
//!
//! - **No ambient authority.**  Every function takes its inputs explicitly.
//!   Nothing here reads a clock, file, or network socket.
//! - **Deterministic.**  The same entries always produce the same result.
//! - **Fail-closed.**  Any inconsistency is recorded as an
//!   [`IntegrityViolation`]; the verifier never silently skips a check.

use serde::{Deserialize, Serialize};

/// A log entry as the verifier sees it.
///
/// This is a projection of the full receipt: only the fields needed for
/// integrity verification.  The caller extracts these from whatever
/// envelope format the entries are stored in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// 1-based sequence number within a node's chain.
    pub sequence: u64,
    /// Entry timestamp in milliseconds since the Unix epoch.
    pub timestamp_ms: i64,
    /// SHA-256 hash of this entry's canonical content, as the caller states
    /// it. This module trusts the value and cannot check it: see the module
    /// documentation.
    pub entry_hash: [u8; 32],
    /// Hash of the preceding entry (`None` iff `sequence == 1`).
    pub prev_hash: Option<[u8; 32]>,
}

/// A violation of the append-only property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IntegrityViolation {
    /// The entry's `prev_hash` does not match the hash of the preceding entry.
    HashChainBroken {
        /// The hash of the preceding entry.
        expected_prev: [u8; 32],
        /// The `prev_hash` the entry actually carried.
        found_prev: [u8; 32],
        /// Sequence number of the entry with the broken link.
        at_sequence: u64,
    },
    /// A gap in the sequence: entries were skipped.
    SequenceGap {
        /// The sequence number that should have followed.
        expected: u64,
        /// The sequence number that was found instead.
        found: u64,
    },
    /// An entry's timestamp is earlier than the preceding entry's.
    TimestampRegression {
        /// Sequence number of the regressing entry.
        entry: u64,
        /// Timestamp of the preceding entry.
        prev_timestamp: i64,
        /// Timestamp of the regressing entry.
        entry_timestamp: i64,
    },
    /// Two entries share the same sequence number.
    DuplicateSequence {
        /// The duplicated sequence number.
        sequence: u64,
    },
}

/// The result of verifying a contiguous range of entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperEvidence {
    /// All violations found (empty when the range is clean).
    pub violations: Vec<IntegrityViolation>,
    /// How many entries were examined.
    pub entries_checked: u64,
    /// Sequence number of the first entry, if any.
    pub first_sequence: Option<u64>,
    /// Sequence number of the last entry, if any.
    pub last_sequence: Option<u64>,
}

impl TamperEvidence {
    /// Whether the verified range is clean.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty()
    }
}

/// A certificate that a contiguous range passed all integrity checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppendOnlyProof {
    /// Sequence number of the first verified entry.
    pub first_sequence: u64,
    /// Sequence number of the last verified entry.
    pub last_sequence: u64,
    /// Hash of the first verified entry.
    pub first_hash: [u8; 32],
    /// Hash of the last verified entry.
    pub last_hash: [u8; 32],
    /// Total number of entries in the verified range.
    pub entries_verified: u64,
}

/// Verifies the append-only property of a slice of audit entries.
///
/// Entries must be in sequence order.  The function checks:
/// 1. Each entry's `prev_hash` matches the preceding entry's `entry_hash`.
/// 2. Sequence numbers are strictly increasing with no gaps.
/// 3. Timestamps never regress.
/// 4. No duplicate sequence numbers.
///
/// Returns [`TamperEvidence`] with all violations found (empty if clean),
/// or an [`AppendOnlyProof`] if the entire range is valid.
pub fn verify_append_only(entries: &[AuditEntry]) -> TamperEvidence {
    let mut violations = Vec::new();

    if entries.is_empty() {
        return TamperEvidence {
            violations,
            entries_checked: 0,
            first_sequence: None,
            last_sequence: None,
        };
    }

    for window in entries.windows(2) {
        let (Some(prev), Some(curr)) = (window.first(), window.get(1)) else {
            continue;
        };

        // Hash chain: curr.prev_hash must equal prev.entry_hash
        match &curr.prev_hash {
            Some(claimed_prev) if *claimed_prev != prev.entry_hash => {
                violations.push(IntegrityViolation::HashChainBroken {
                    expected_prev: prev.entry_hash,
                    found_prev: *claimed_prev,
                    at_sequence: curr.sequence,
                });
            }
            None => {
                // A non-first entry with no prev_hash is a broken chain
                violations.push(IntegrityViolation::HashChainBroken {
                    expected_prev: prev.entry_hash,
                    found_prev: [0u8; 32],
                    at_sequence: curr.sequence,
                });
            }
            _ => {}
        }

        // Sequence: must be strictly increasing by exactly 1
        if curr.sequence == prev.sequence {
            violations.push(IntegrityViolation::DuplicateSequence {
                sequence: curr.sequence,
            });
        } else if curr.sequence != prev.sequence.saturating_add(1) {
            violations.push(IntegrityViolation::SequenceGap {
                expected: prev.sequence.saturating_add(1),
                found: curr.sequence,
            });
        }

        // Timestamps must not regress
        if curr.timestamp_ms < prev.timestamp_ms {
            violations.push(IntegrityViolation::TimestampRegression {
                entry: curr.sequence,
                prev_timestamp: prev.timestamp_ms,
                entry_timestamp: curr.timestamp_ms,
            });
        }
    }

    // The first entry: if it has prev_hash it should be None for seq 1
    // (but we don't enforce what the "correct" first prev_hash is —
    //  the caller supplies the genesis hash if needed via AirGappedVerifier)

    let first_seq = entries.first().map(|e| e.sequence);
    let last_seq = entries.last().map(|e| e.sequence);

    TamperEvidence {
        violations,
        entries_checked: entries.len() as u64,
        first_sequence: first_seq,
        last_sequence: last_seq,
    }
}

/// Builds an [`AppendOnlyProof`] for `entries`, given the evidence of
/// verifying those same entries.
///
/// The entries are verified again here and the result must equal `evidence`.
/// The evidence is therefore bound to the entries: clean evidence taken from
/// another range, or from no entries at all, does not certify a chain that
/// would not pass on its own.
///
/// Returns `None` if `entries` is empty, does not verify cleanly, or is not
/// the range `evidence` describes.
#[must_use]
pub fn proof_from_evidence(
    evidence: &TamperEvidence,
    entries: &[AuditEntry],
) -> Option<AppendOnlyProof> {
    if entries.is_empty() {
        return None;
    }
    let verified = verify_append_only(entries);
    if !verified.is_clean() || verified != *evidence {
        return None;
    }
    let first = entries.first()?;
    let last = entries.last()?;
    Some(AppendOnlyProof {
        first_sequence: first.sequence,
        last_sequence: last.sequence,
        first_hash: first.entry_hash,
        last_hash: last.entry_hash,
        entries_verified: verified.entries_checked,
    })
}

/// A stateful verifier that processes entries incrementally without network
/// access.
///
/// Feed it entries one at a time or in batches; it accumulates violations
/// and tracks the chain head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AirGappedVerifier {
    /// The sequence number of the first entry examined, as that entry gave
    /// it. Kept, and not worked back from the last one, because a chain with
    /// a gap is exactly what this verifier must describe correctly.
    first_sequence: Option<u64>,
    last_hash: Option<[u8; 32]>,
    last_sequence: Option<u64>,
    last_timestamp: Option<i64>,
    entries_verified: u64,
    violations: Vec<IntegrityViolation>,
}

impl AirGappedVerifier {
    /// A verifier with no prior chain state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            first_sequence: None,
            last_hash: None,
            last_sequence: None,
            last_timestamp: None,
            entries_verified: 0,
            violations: Vec::new(),
        }
    }

    /// A verifier that starts from a known chain head.
    ///
    /// Use this when verifying a range that does not start at sequence 1:
    /// pass the hash and sequence of the last verified entry.
    #[must_use]
    pub fn from_checkpoint(last_hash: [u8; 32], last_sequence: u64, last_timestamp: i64) -> Self {
        Self {
            first_sequence: None,
            last_hash: Some(last_hash),
            last_sequence: Some(last_sequence),
            last_timestamp: Some(last_timestamp),
            entries_verified: 0,
            violations: Vec::new(),
        }
    }

    /// Verifies one entry against the running chain state.
    pub fn verify_entry(&mut self, entry: &AuditEntry) {
        // Hash chain
        if let Some(expected) = &self.last_hash {
            match &entry.prev_hash {
                Some(claimed) if claimed != expected => {
                    self.violations.push(IntegrityViolation::HashChainBroken {
                        expected_prev: *expected,
                        found_prev: *claimed,
                        at_sequence: entry.sequence,
                    });
                }
                None => {
                    self.violations.push(IntegrityViolation::HashChainBroken {
                        expected_prev: *expected,
                        found_prev: [0u8; 32],
                        at_sequence: entry.sequence,
                    });
                }
                _ => {}
            }
        }

        // Sequence
        if let Some(last_seq) = self.last_sequence {
            if entry.sequence == last_seq {
                self.violations.push(IntegrityViolation::DuplicateSequence {
                    sequence: entry.sequence,
                });
            } else if entry.sequence != last_seq.saturating_add(1) {
                self.violations.push(IntegrityViolation::SequenceGap {
                    expected: last_seq.saturating_add(1),
                    found: entry.sequence,
                });
            }
        }

        // Timestamp
        if let Some(prev_ts) = self.last_timestamp
            && entry.timestamp_ms < prev_ts
        {
            self.violations
                .push(IntegrityViolation::TimestampRegression {
                    entry: entry.sequence,
                    prev_timestamp: prev_ts,
                    entry_timestamp: entry.timestamp_ms,
                });
        }

        if self.entries_verified == 0 {
            self.first_sequence = Some(entry.sequence);
        }
        self.last_hash = Some(entry.entry_hash);
        self.last_sequence = Some(entry.sequence);
        self.last_timestamp = Some(entry.timestamp_ms);
        self.entries_verified = self.entries_verified.saturating_add(1);
    }

    /// Verifies a batch of entries in order.
    pub fn verify_batch(&mut self, entries: &[AuditEntry]) {
        for entry in entries {
            self.verify_entry(entry);
        }
    }

    /// Consumes the verifier and returns the accumulated evidence.
    #[must_use]
    pub fn finish(self) -> TamperEvidence {
        TamperEvidence {
            violations: self.violations,
            entries_checked: self.entries_verified,
            first_sequence: self.first_sequence,
            last_sequence: self.last_sequence,
        }
    }

    /// The number of violations found so far.
    #[must_use]
    pub fn violation_count(&self) -> usize {
        self.violations.len()
    }

    /// Whether the chain is clean so far.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty()
    }

    /// How many entries have been verified.
    #[must_use]
    pub fn entries_verified(&self) -> u64 {
        self.entries_verified
    }
}

impl Default for AirGappedVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::cast_possible_truncation)]
    fn chain(start_seq: u64, count: u64) -> Vec<AuditEntry> {
        let mut entries = Vec::with_capacity(count as usize);
        let mut prev: Option<[u8; 32]> = None;
        for i in 0..count {
            let seq = start_seq.saturating_add(i);
            let mut hash = [0u8; 32];
            hash[0] = (seq & 0xFF) as u8;
            hash[1] = ((seq >> 8) & 0xFF) as u8;
            let ts = i64::try_from(i)
                .unwrap_or(i64::MAX)
                .saturating_add(1)
                .saturating_mul(1000);
            entries.push(AuditEntry {
                sequence: seq,
                timestamp_ms: ts,
                entry_hash: hash,
                prev_hash: prev,
            });
            prev = Some(hash);
        }
        entries
    }

    #[test]
    fn clean_chain_produces_no_violations() {
        let entries = chain(1, 10);
        let evidence = verify_append_only(&entries);
        assert!(evidence.is_clean());
        assert_eq!(evidence.entries_checked, 10);
        assert_eq!(evidence.first_sequence, Some(1));
        assert_eq!(evidence.last_sequence, Some(10));
    }

    #[test]
    fn empty_input_is_clean() {
        let evidence = verify_append_only(&[]);
        assert!(evidence.is_clean());
        assert_eq!(evidence.entries_checked, 0);
        assert_eq!(evidence.first_sequence, None);
    }

    #[test]
    fn single_entry_is_clean() {
        let entries = chain(1, 1);
        let evidence = verify_append_only(&entries);
        assert!(evidence.is_clean());
        assert_eq!(evidence.entries_checked, 1);
    }

    #[test]
    fn broken_hash_chain_detected() {
        let mut entries = chain(1, 5);
        entries[2].prev_hash = Some([0xFF; 32]); // wrong prev_hash
        let evidence = verify_append_only(&entries);
        assert!(!evidence.is_clean());
        assert_eq!(evidence.violations.len(), 1);
        assert!(matches!(
            &evidence.violations[0],
            IntegrityViolation::HashChainBroken { at_sequence: 3, .. }
        ));
    }

    #[test]
    fn sequence_gap_detected() {
        let mut entries = chain(1, 5);
        entries[3].sequence = 10; // gap from 3 to 10
        let evidence = verify_append_only(&entries);
        assert!(!evidence.is_clean());
        assert!(evidence.violations.iter().any(|v| matches!(
            v,
            IntegrityViolation::SequenceGap {
                expected: 4,
                found: 10,
            }
        )));
    }

    #[test]
    fn duplicate_sequence_detected() {
        let mut entries = chain(1, 5);
        entries[2].sequence = entries[1].sequence; // duplicate
        let evidence = verify_append_only(&entries);
        assert!(!evidence.is_clean());
        assert!(
            evidence
                .violations
                .iter()
                .any(|v| matches!(v, IntegrityViolation::DuplicateSequence { sequence: 2 }))
        );
    }

    #[test]
    fn timestamp_regression_detected() {
        let mut entries = chain(1, 5);
        entries[3].timestamp_ms = 1; // regression
        let evidence = verify_append_only(&entries);
        assert!(!evidence.is_clean());
        assert!(
            evidence
                .violations
                .iter()
                .any(|v| matches!(v, IntegrityViolation::TimestampRegression { entry: 4, .. }))
        );
    }

    #[test]
    fn multiple_violations_all_reported() {
        let mut entries = chain(1, 5);
        entries[1].prev_hash = Some([0xBB; 32]); // broken chain
        entries[2].sequence = entries[1].sequence; // duplicate
        entries[3].timestamp_ms = 0; // regression
        let evidence = verify_append_only(&entries);
        assert!(evidence.violations.len() >= 3);
    }

    #[test]
    fn proof_from_clean_evidence() {
        let entries = chain(1, 5);
        let evidence = verify_append_only(&entries);
        let proof = proof_from_evidence(&evidence, &entries);
        assert!(proof.is_some());
        let proof = proof.unwrap();
        assert_eq!(proof.first_sequence, 1);
        assert_eq!(proof.last_sequence, 5);
        assert_eq!(proof.entries_verified, 5);
        assert_eq!(proof.first_hash, entries[0].entry_hash);
        assert_eq!(proof.last_hash, entries[4].entry_hash);
    }

    #[test]
    fn proof_from_dirty_evidence_is_none() {
        let mut entries = chain(1, 5);
        entries[2].prev_hash = Some([0xFF; 32]);
        let evidence = verify_append_only(&entries);
        assert!(proof_from_evidence(&evidence, &entries).is_none());
    }

    #[test]
    fn air_gapped_verifier_matches_batch() {
        let entries = chain(1, 10);
        let batch_evidence = verify_append_only(&entries);

        let mut verifier = AirGappedVerifier::new();
        verifier.verify_batch(&entries);
        let incremental_evidence = verifier.finish();

        assert_eq!(batch_evidence.is_clean(), incremental_evidence.is_clean());
        assert_eq!(
            batch_evidence.entries_checked,
            incremental_evidence.entries_checked
        );
    }

    #[test]
    fn air_gapped_verifier_incremental() {
        let entries = chain(1, 6);
        let mut verifier = AirGappedVerifier::new();
        for entry in &entries {
            verifier.verify_entry(entry);
        }
        assert!(verifier.is_clean());
        assert_eq!(verifier.entries_verified(), 6);
    }

    #[test]
    fn air_gapped_verifier_from_checkpoint() {
        let full = chain(1, 10);
        // Verify first 5, then continue from checkpoint
        let checkpoint_hash = full[4].entry_hash;
        let checkpoint_seq = full[4].sequence;
        let checkpoint_ts = full[4].timestamp_ms;

        let mut verifier =
            AirGappedVerifier::from_checkpoint(checkpoint_hash, checkpoint_seq, checkpoint_ts);
        verifier.verify_batch(&full[5..]);
        assert!(verifier.is_clean());
        assert_eq!(verifier.entries_verified(), 5);
    }

    #[test]
    fn air_gapped_verifier_detects_broken_chain() {
        let mut entries = chain(1, 5);
        entries[3].prev_hash = Some([0xCC; 32]);

        let mut verifier = AirGappedVerifier::new();
        verifier.verify_batch(&entries);
        assert!(!verifier.is_clean());
        assert_eq!(verifier.violation_count(), 1);
    }

    #[test]
    fn missing_prev_hash_on_non_first_entry() {
        let mut entries = chain(1, 3);
        entries[2].prev_hash = None;
        let evidence = verify_append_only(&entries);
        assert!(!evidence.is_clean());
        assert!(matches!(
            &evidence.violations[0],
            IntegrityViolation::HashChainBroken { at_sequence: 3, .. }
        ));
    }
    // ----- PR #233 review findings -----

    /// A chain whose third entry does not link to its second.
    fn broken_chain() -> Vec<AuditEntry> {
        let mut entries = chain(1, 5);
        entries[2].prev_hash = Some([0xEE; 32]);
        entries
    }

    // `proof_from_evidence` took the evidence on trust: clean evidence from
    // any other range, even from no entries, certified a broken chain.
    #[test]
    fn clean_evidence_of_another_range_does_not_certify_a_broken_chain() {
        let broken = broken_chain();
        assert!(!verify_append_only(&broken).is_clean());
        for borrowed in [
            verify_append_only(&[]),
            verify_append_only(&chain(1, 5)),
            verify_append_only(&chain(7, 3)),
        ] {
            assert!(borrowed.is_clean());
            assert_eq!(proof_from_evidence(&borrowed, &broken), None);
        }
    }

    #[test]
    fn evidence_must_describe_the_entries_it_is_offered_with() {
        let entries = chain(1, 5);
        // Clean evidence, clean entries, but not the same range.
        assert_eq!(
            proof_from_evidence(&verify_append_only(&chain(1, 4)), &entries),
            None
        );
        assert_eq!(
            proof_from_evidence(&verify_append_only(&chain(2, 5)), &entries),
            None
        );
        // The evidence of these entries gives the proof of these entries.
        let proof = proof_from_evidence(&verify_append_only(&entries), &entries).unwrap();
        assert_eq!(proof.entries_verified, 5);
        assert_eq!((proof.first_sequence, proof.last_sequence), (1, 5));
        assert_eq!(proof.first_hash, entries[0].entry_hash);
        assert_eq!(proof.last_hash, entries[4].entry_hash);
    }

    // The streaming verifier worked the first sequence number back from the
    // last one and the count, which is only right for a chain with no gap:
    // the one case in which an investigator reads the field.
    #[test]
    fn the_streaming_verifier_reports_the_first_sequence_it_saw() {
        let mut first = chain(1, 1);
        let mut later = chain(10, 1);
        later[0].prev_hash = Some(first[0].entry_hash);
        first.append(&mut later);

        let mut verifier = AirGappedVerifier::new();
        verifier.verify_batch(&first);
        let evidence = verifier.finish();
        assert_eq!(evidence.first_sequence, Some(1));
        assert_eq!(evidence.last_sequence, Some(10));
        assert_eq!(
            evidence.violations,
            vec![IntegrityViolation::SequenceGap {
                expected: 2,
                found: 10
            }]
        );
    }

    #[test]
    fn the_streaming_and_batch_verifiers_give_the_same_evidence() {
        for entries in [chain(1, 6), chain(40, 3), broken_chain(), {
            let mut gap = chain(1, 4);
            gap.remove(1);
            gap
        }] {
            let mut verifier = AirGappedVerifier::new();
            verifier.verify_batch(&entries);
            let streamed = verifier.finish();
            assert_eq!(streamed, verify_append_only(&entries));
            // So evidence from either verifier is accepted for a clean chain.
            assert_eq!(
                proof_from_evidence(&streamed, &entries).is_some(),
                streamed.is_clean()
            );
        }
    }
}
