//! The two hash functions of RFC 9162 section 2.1.1, and the root of a tree
//! with no leaves.

use tatarus_core::Sha256Digest;
use tatarus_crypto::{Sha256, sha256};

/// The byte in front of the input of a leaf hash.
const LEAF_PREFIX: u8 = 0x00;
/// The byte in front of the input of an interior node hash.
const NODE_PREFIX: u8 = 0x01;

/// The hash of one leaf: SHA-256 over `0x00` followed by `data`.
///
/// The prefix is what keeps a leaf and an interior node apart. Without it, the
/// 64 bytes of two child hashes could be offered as a leaf whose hash is that
/// of the node above them, and a proof for the "leaf" would verify against the
/// real root. `data` is whatever the log commits to; for a receipt chain it is
/// the receipt hash.
#[must_use]
pub fn leaf_hash(data: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(&[LEAF_PREFIX]);
    hasher.update(data);
    hasher.finish()
}

/// The hash of an interior node: SHA-256 over `0x01`, the left child and the
/// right child.
#[must_use]
pub fn node_hash(left: &Sha256Digest, right: &Sha256Digest) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(&[NODE_PREFIX]);
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    hasher.finish()
}

/// The root of a tree with no leaves: the SHA-256 of the empty string.
#[must_use]
pub fn empty_root() -> Sha256Digest {
    sha256(b"")
}
