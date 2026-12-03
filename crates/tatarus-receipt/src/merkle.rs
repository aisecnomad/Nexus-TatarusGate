//! Merkle commitments over receipt hashes (spec: *Observability and audit*,
//! integrity: "Merkle checkpoint every 10 s (RFC 6962 leaf/node prefixes)").
//!
//! Leaves are `SHA-256(0x00 ‖ receipt_hash)` where `receipt_hash` is the UTF-8
//! `sha256:<hex>` string; interior nodes are `SHA-256(0x01 ‖ left ‖ right)`.
//! An unpaired node is promoted, never duplicated, so a duplicated tail cannot
//! produce the same root (the CVE-2012-2459 shape). This is the Nexus-Symbiote
//! construction, and bottom-up promotion yields exactly the RFC 6962 tree hash.

use tatarus_crypto::{Sha256Digest, sha256, sha256_parts};

const LEAF: [u8; 1] = [0x00];
const NODE: [u8; 1] = [0x01];

/// Root of the empty tree: SHA-256 of the empty string (RFC 6962 §2.1).
#[must_use]
pub fn empty_root() -> Sha256Digest {
    sha256(b"")
}

/// Leaf hash of one receipt hash string.
#[must_use]
pub fn leaf_hash(receipt_hash: &str) -> Sha256Digest {
    sha256_parts(&[&LEAF, receipt_hash.as_bytes()])
}

fn node_hash(left: &Sha256Digest, right: &Sha256Digest) -> Sha256Digest {
    sha256_parts(&[&NODE, &left.0, &right.0])
}

/// Root over a list of receipt hashes.
#[must_use]
pub fn merkle_root(receipt_hashes: &[String]) -> Sha256Digest {
    let mut level: Vec<Sha256Digest> = receipt_hashes.iter().map(|h| leaf_hash(h)).collect();
    if level.is_empty() {
        return empty_root();
    }
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [left, right] => node_hash(left, right),
                [single] => *single,
                _ => empty_root(), // chunks(2) yields one or two items
            })
            .collect();
    }
    level.first().copied().unwrap_or_else(empty_root)
}

/// The root of everything appended so far, in O(log n) memory.
///
/// Holds the roots of the perfect subtrees on the right edge of the tree
/// (largest first). A node that appends receipts for 30 days cannot keep every
/// hash in memory, yet must checkpoint the root of its whole chain.
#[derive(Debug, Clone, Default)]
pub struct MerkleFrontier {
    /// (subtree height, root), heights strictly decreasing.
    peaks: Vec<(u32, Sha256Digest)>,
    size: u64,
}

impl MerkleFrontier {
    /// An empty frontier.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends one receipt hash.
    pub fn push(&mut self, receipt_hash: &str) {
        let mut carry = (0_u32, leaf_hash(receipt_hash));
        while let Some(&(height, peak)) = self.peaks.last() {
            if height != carry.0 {
                break;
            }
            self.peaks.pop();
            carry = (height.saturating_add(1), node_hash(&peak, &carry.1));
        }
        self.peaks.push(carry);
        self.size = self.size.saturating_add(1);
    }

    /// Number of leaves.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Current root: fold the peaks from the smallest (rightmost) upwards.
    #[must_use]
    pub fn root(&self) -> Sha256Digest {
        let mut iter = self.peaks.iter().rev();
        let Some(&(_, mut acc)) = iter.next() else {
            return empty_root();
        };
        for (_, peak) in iter {
            acc = node_hash(peak, &acc);
        }
        acc
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]
    use super::*;

    fn hashes(n: usize) -> Vec<String> {
        (0..n)
            .map(|i| sha256(i.to_string().as_bytes()).prefixed())
            .collect()
    }

    /// RFC 6962 §2.1 recursive definition, used as the reference.
    fn rfc6962(leaves: &[String]) -> Sha256Digest {
        match leaves.len() {
            0 => empty_root(),
            1 => leaf_hash(&leaves[0]),
            n => {
                let k = n.next_power_of_two() / 2;
                node_hash(&rfc6962(&leaves[..k]), &rfc6962(&leaves[k..]))
            }
        }
    }

    #[test]
    fn promotion_equals_rfc6962_and_frontier_equals_batch() {
        let all = hashes(130);
        let mut frontier = MerkleFrontier::new();
        assert_eq!(frontier.root(), empty_root());
        for n in 1..=all.len() {
            frontier.push(&all[n - 1]);
            let batch = merkle_root(&all[..n]);
            assert_eq!(batch, rfc6962(&all[..n]), "n={n}");
            assert_eq!(frontier.root(), batch, "n={n}");
            assert_eq!(frontier.size(), n as u64);
        }
    }

    #[test]
    fn duplicated_tail_changes_the_root() {
        let mut three = hashes(3);
        let root3 = merkle_root(&three);
        three.push(three[2].clone());
        assert_ne!(merkle_root(&three), root3);
    }

    #[test]
    fn empty_root_is_sha256_of_nothing() {
        assert_eq!(
            merkle_root(&[]).prefixed(),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
