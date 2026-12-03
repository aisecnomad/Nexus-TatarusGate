//! Zone labels that follow content across turns (spec: *Inspection*, "labels
//! follow content across turns").
//!
//! Agents resend history on every turn, and the history is under the agent's
//! control. The Engine records a keyed digest of each normalised block with
//! its verified zone when the block first enters the tree; on later turns a
//! block is recognised by digest. A block that cannot be attributed, or was
//! altered by even one character, is Z3.

use std::collections::HashMap;

use tatarus_crypto::KeyedHasher;

use crate::zone::Zone;

/// The workload's `stateIsolation`, which decides the zone of unknown blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    /// One pod per delegation tree.
    PerTxnPod,
    /// One user per instance.
    SingleUser,
    /// Fresh state per request.
    PerRequest,
    /// Shared mutable state (also the value when the Registry has none).
    SharedMutable,
}

/// Per-tree record of block digests and their verified zones.
#[derive(Debug)]
pub struct BlockLedger {
    hasher: KeyedHasher,
    blocks: HashMap<[u8; 32], Zone>,
}

/// Normalises a block before hashing: Unicode-unaware whitespace collapse
/// only, so cosmetic re-wrapping by a client does not demote a block, while
/// any change to the words does.
#[must_use]
pub fn normalize_block(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl BlockLedger {
    /// A ledger keyed with the tenant's block-label key.
    #[must_use]
    pub fn new(hasher: KeyedHasher) -> Self {
        Self {
            hasher,
            blocks: HashMap::new(),
        }
    }

    fn key(&self, text: &str) -> [u8; 32] {
        self.hasher.tag(normalize_block(text).as_bytes())
    }

    /// Records a block where it entered, with its verified zone. A block seen
    /// again in a less trusted zone keeps the less trusted one.
    pub fn record(&mut self, text: &str, zone: Zone) {
        let k = self.key(text);
        let entry = self.blocks.entry(k).or_insert(zone);
        *entry = entry.least_trusted(zone);
    }

    /// The zone of a block in resent history.
    ///
    /// Unknown blocks are Z3, except that a workload whose every reachable
    /// source is mediated may use the least trusted zone the tree has taken
    /// in — never for `single_user` or `shared_mutable` workloads.
    #[must_use]
    pub fn zone_of(
        &self,
        text: &str,
        all_sources_mediated: bool,
        isolation: Isolation,
        tree_least_trusted: Zone,
    ) -> Zone {
        if let Some(zone) = self.blocks.get(&self.key(text)) {
            return *zone;
        }
        let shared = matches!(isolation, Isolation::SingleUser | Isolation::SharedMutable);
        if all_sources_mediated && !shared {
            tree_least_trusted
        } else {
            Zone::Z3
        }
    }
}
