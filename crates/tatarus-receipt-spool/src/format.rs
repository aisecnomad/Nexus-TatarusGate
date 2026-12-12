//! What the spool writes to disk, and how one frame is sealed and opened.
//!
//! A spool is a directory of segment files named after the index of their
//! first entry: `<20 decimal digits>.spool`. Entries are numbered from 1 over
//! the life of the spool and are never renumbered. A segment file is a
//! sequence of frames:
//!
//! ```text
//! +----------------+-------------------------------------------+
//! | length: u32 BE | AES-256-GCM: nonce || ciphertext || tag   |
//! +----------------+-------------------------------------------+
//! ```
//!
//! The plaintext of a frame is the RFC 8785 canonical JSON of one [`Entry`].
//! Its associated data is the stream, the segment and the entry's index, so a
//! frame opens only at the place it was written, in the spool of the stream it
//! was written for, under the key it was sealed with.
//!
//! The first entry of every segment is a [`Entry::Segment`] header: the state
//! of the chain where the segment starts. The ledger's copy makes the older
//! segments unnecessary, and they are deleted; the header of the oldest
//! remaining segment is then where the spool's chain resumes.

use serde::{Deserialize, Serialize};
use tatarus_audit_ledger::{NodeInstanceId, SignedCheckpoint, SignedReceipt};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{KeyId, Sha256Digest, UnixMillis};
use tatarus_crypto::aead::{AeadError, SealingKey};
use tatarus_crypto::frame_fields;
use zeroize::Zeroizing;

use crate::frontier::Frontier;

/// The format of a segment, recorded in its header.
pub(crate) const SEGMENT_FORMAT: &str = "tatarusgate/receipt-spool-segment/v1";
/// The first field of every frame's associated data.
const FRAME_CONTEXT: &[u8] = b"tatarusgate/receipt-spool-frame/v1";
/// Bytes in a frame's length prefix.
pub(crate) const LENGTH_PREFIX: usize = 4;
/// [`LENGTH_PREFIX`], as a file offset.
pub(crate) const LENGTH_PREFIX_BYTES: u64 = 4;
/// The largest sealed entry: room for the largest envelope the ledger takes
/// (64 KiB), encoded inside an entry. A receipt or a checkpoint is a few
/// kilobytes, and a header holds at most 64 subtree roots. A longer length on
/// disk is damage, and is never allocated.
pub(crate) const MAX_SEALED_BYTES: usize = 128 * 1024;
/// The suffix of a segment file.
pub(crate) const SEGMENT_SUFFIX: &str = ".spool";
/// Digits in a segment file's name.
const NAME_DIGITS: usize = 20;

/// Limits for parsing an entry the spool wrote itself.
const ENTRY_LIMITS: Limits = Limits::new(MAX_SEALED_BYTES, 16, 4096);

/// The state of the node's chain at a point in the spool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChainState {
    /// The sequence number the next receipt takes.
    pub(crate) next_seq: u64,
    /// The chain link hash of the last receipt, which the next one records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) prev_link: Option<Sha256Digest>,
    /// The right edge of the Merkle tree over every receipt so far.
    pub(crate) tree: Frontier,
    /// The sequence number the next checkpoint takes.
    pub(crate) next_checkpoint_seq: u64,
    /// When the last checkpoint was signed. A checkpoint is never signed
    /// earlier than the one before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_checkpoint_at: Option<UnixMillis>,
    /// How many receipts the last checkpoint covers, when known: a spool that
    /// resumed the ledger's checkpoint count does not know it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_checkpoint_size: Option<u64>,
}

impl ChainState {
    /// The state of a chain with no receipts and no checkpoints.
    pub(crate) const fn genesis() -> Self {
        Self {
            next_seq: 1,
            prev_link: None,
            tree: Frontier::empty(),
            next_checkpoint_seq: 1,
            last_checkpoint_at: None,
            last_checkpoint_size: None,
        }
    }

    /// Whether the parts agree with each other: a tree with one leaf per
    /// receipt, a link exactly when there was a receipt, a last checkpoint
    /// time exactly when there was a checkpoint, a last checkpoint size only
    /// then and covering no more than the tree, and sequence numbers that
    /// start at 1.
    pub(crate) fn is_consistent(&self) -> bool {
        let checkpointed = self.next_checkpoint_seq > 1;
        self.next_seq >= 1
            && self.next_checkpoint_seq >= 1
            && self.tree.is_well_formed()
            && self.next_seq.checked_sub(1) == Some(self.tree.size)
            && (self.next_seq == 1) == self.prev_link.is_none()
            && checkpointed == self.last_checkpoint_at.is_some()
            && self
                .last_checkpoint_size
                .is_none_or(|size| checkpointed && size <= self.tree.size)
    }

    /// Continues the chain's checkpoints from the `held` the ledger has,
    /// after the ones the spool wrote were dropped: the next takes number
    /// `held + 1`, is signed no earlier than `now` and than the last one
    /// the spool wrote (which is no earlier than any the ledger holds, so
    /// the ledger sees no step back in time), and covers the chain again,
    /// since what the last one covered is not known.
    pub(crate) fn resume_checkpoints(&mut self, held: u64, now: UnixMillis) {
        self.next_checkpoint_seq = held.saturating_add(1);
        self.last_checkpoint_at =
            (held > 0).then(|| self.last_checkpoint_at.map_or(now, |last| last.max(now)));
        self.last_checkpoint_size = None;
    }

    /// Whether this is `before` with its checkpoints resumed by
    /// [`ChainState::resume_checkpoints`]: the same receipts, and
    /// checkpoints numbered on from no further than before, with what the
    /// last covered unknown and its time no earlier. A segment header that a
    /// compaction wrote looks like this to the segments it was to replace,
    /// when a crash left both.
    pub(crate) fn resumes(&self, before: &Self) -> bool {
        self.tree == before.tree
            && self.prev_link == before.prev_link
            && self.next_seq == before.next_seq
            && self.last_checkpoint_size.is_none()
            && self.next_checkpoint_seq <= before.next_checkpoint_seq
            && match (self.last_checkpoint_at, before.last_checkpoint_at) {
                (None, _) => true,
                (Some(_), None) => false,
                (Some(resumed), Some(earlier)) => resumed >= earlier,
            }
    }

    /// How many receipts the chain holds.
    pub(crate) const fn receipts(&self) -> u64 {
        self.tree.size
    }

    /// How many checkpoints the chain holds.
    pub(crate) const fn checkpoints(&self) -> u64 {
        self.next_checkpoint_seq.saturating_sub(1)
    }
}

/// The header that opens a segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SegmentHeader {
    /// Always [`SEGMENT_FORMAT`].
    pub(crate) format: String,
    /// The node replica whose chain this is.
    pub(crate) stream: NodeInstanceId,
    /// The index of this header, which names the segment.
    pub(crate) first_index: u64,
    /// The audit key that signs every entry of this segment.
    pub(crate) signer: KeyId,
    /// The chain where this segment starts.
    pub(crate) chain: ChainState,
}

/// One entry of the spool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Entry {
    /// The header of a segment. It stays on the node.
    Segment(SegmentHeader),
    /// A receipt of the node's chain.
    Receipt(SignedReceipt),
    /// A checkpoint over the node's chain.
    Checkpoint(SignedCheckpoint),
}

/// Why a frame could not be made or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FrameError {
    /// The entry could not be encoded, or its sealed form is over the limit.
    #[error("the entry could not be encoded within the frame limit")]
    Encode,
    /// The key refused to seal: it failed or has sealed all it may.
    #[error("the spool key could not seal the entry: {0}")]
    Seal(AeadError),
    /// The frame did not open under this key at this place, or what it holds
    /// is not an entry.
    #[error("the frame is not an authentic entry of this spool at this place")]
    Damaged,
}

/// The associated data of the frame with `index` in the segment that starts
/// at `first_index`.
fn associated_data(stream: &NodeInstanceId, first_index: u64, index: u64) -> Vec<u8> {
    let stream = stream.to_string();
    frame_fields(&[
        FRAME_CONTEXT,
        stream.as_bytes(),
        &first_index.to_be_bytes(),
        &index.to_be_bytes(),
    ])
}

/// Seals `entry` for its place and puts the length in front.
pub(crate) fn seal_frame(
    key: &SealingKey,
    stream: &NodeInstanceId,
    first_index: u64,
    index: u64,
    entry: &Entry,
) -> Result<Vec<u8>, FrameError> {
    let plaintext = Zeroizing::new(canonical_bytes_of(entry).map_err(|_| FrameError::Encode)?);
    let sealed = key
        .seal(&associated_data(stream, first_index, index), &plaintext)
        .map_err(FrameError::Seal)?;
    if sealed.len() > MAX_SEALED_BYTES {
        return Err(FrameError::Encode);
    }
    let length = u32::try_from(sealed.len()).map_err(|_| FrameError::Encode)?;
    let mut frame = Vec::with_capacity(sealed.len().saturating_add(LENGTH_PREFIX));
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&sealed);
    Ok(frame)
}

/// Opens the sealed bytes of a frame at its place.
pub(crate) fn open_frame(
    key: &SealingKey,
    stream: &NodeInstanceId,
    first_index: u64,
    index: u64,
    sealed: &[u8],
) -> Result<Entry, FrameError> {
    let plaintext = key
        .open(&associated_data(stream, first_index, index), sealed)
        .map_err(|_| FrameError::Damaged)?;
    parse_as(&plaintext, &ENTRY_LIMITS).map_err(|_| FrameError::Damaged)
}

/// The file name of the segment whose first entry has `first_index`.
pub(crate) fn segment_name(first_index: u64) -> String {
    format!("{first_index:0NAME_DIGITS$}{SEGMENT_SUFFIX}")
}

/// The first index named by a segment file's name, if it is one.
pub(crate) fn parse_segment_name(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(SEGMENT_SUFFIX)?;
    if digits.len() != NAME_DIGITS || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|first| *first >= 1)
}

#[cfg(test)]
mod tests {
    use tatarus_audit_ledger::NodeInstanceId;
    use tatarus_core::SpiffeId;
    use tatarus_crypto::aead::SealingKey;
    use tatarus_crypto::{Secret, SignatureAlgorithm, SigningKey};

    use super::{
        ChainState, Entry, FrameError, LENGTH_PREFIX, SEGMENT_FORMAT, SegmentHeader, open_frame,
        parse_segment_name, seal_frame, segment_name,
    };

    fn stream(name: &str) -> NodeInstanceId {
        NodeInstanceId::unbound(
            SpiffeId::parse(&format!("spiffe://prod.example/ns/gw/sa/{name}")).unwrap(),
        )
    }

    fn header(at: u64, signer: &SigningKey) -> Entry {
        Entry::Segment(SegmentHeader {
            format: SEGMENT_FORMAT.to_owned(),
            stream: stream("gateway"),
            first_index: at,
            signer: signer.key_id(),
            chain: ChainState::genesis(),
        })
    }

    fn key(byte: u8) -> SealingKey {
        SealingKey::new(&Secret::new(&[byte; 32])).unwrap()
    }

    #[test]
    fn a_frame_opens_only_where_it_was_written() {
        let k = key(7);
        let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let gateway = stream("gateway");
        let frame = seal_frame(&k, &gateway, 1, 1, &header(1, &signer)).unwrap();
        let sealed = &frame[LENGTH_PREFIX..];
        let length = u32::from_be_bytes(frame[..LENGTH_PREFIX].try_into().unwrap());
        assert_eq!(usize::try_from(length).unwrap(), sealed.len());
        assert_eq!(
            open_frame(&k, &gateway, 1, 1, sealed).unwrap(),
            header(1, &signer)
        );

        for (who, first, index) in [(&stream("other"), 1, 1), (&gateway, 2, 1), (&gateway, 1, 2)] {
            assert_eq!(
                open_frame(&k, who, first, index, sealed),
                Err(FrameError::Damaged)
            );
        }
        assert_eq!(
            open_frame(&key(8), &gateway, 1, 1, sealed),
            Err(FrameError::Damaged)
        );
        let mut changed = sealed.to_vec();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(
            open_frame(&k, &gateway, 1, 1, &changed),
            Err(FrameError::Damaged)
        );
    }

    #[test]
    fn the_genesis_state_is_consistent_and_a_changed_one_is_not() {
        let genesis = ChainState::genesis();
        assert!(genesis.is_consistent());
        let mut ahead = genesis.clone();
        ahead.next_seq = 2;
        assert!(!ahead.is_consistent());
        let mut zero = genesis.clone();
        zero.next_checkpoint_seq = 0;
        assert!(!zero.is_consistent());
        let mut unsigned = genesis.clone();
        unsigned.next_checkpoint_seq = 2;
        assert!(!unsigned.is_consistent());
        unsigned.last_checkpoint_at = Some(tatarus_core::UnixMillis(1));
        assert!(unsigned.is_consistent(), "a checkpoint of unknown size");
        unsigned.last_checkpoint_size = Some(0);
        assert!(unsigned.is_consistent());
        let mut beyond = unsigned.clone();
        beyond.last_checkpoint_size = Some(1);
        assert!(!beyond.is_consistent());
        let mut sized_without_one = genesis.clone();
        sized_without_one.last_checkpoint_size = Some(0);
        assert!(!sized_without_one.is_consistent());

        let mut resumed = unsigned.clone();
        resumed.resume_checkpoints(0, tatarus_core::UnixMillis(5));
        assert_eq!(resumed, genesis);
        resumed.resume_checkpoints(3, tatarus_core::UnixMillis(5));
        assert_eq!(resumed.next_checkpoint_seq, 4);
        assert_eq!(
            resumed.last_checkpoint_at,
            Some(tatarus_core::UnixMillis(5))
        );
        assert_eq!(resumed.last_checkpoint_size, None);
        assert!(resumed.is_consistent());
        assert_eq!(resumed.checkpoints(), 3);
        // Resumed from nothing held, the chain is genesis again; resumed
        // from more than it had, it is not a resumption of it.
        assert!(genesis.resumes(&resumed));
        assert!(!resumed.resumes(&genesis));

        // A chain whose last checkpoint was signed later than the clock now
        // reads keeps that time, so the next is not signed earlier.
        let mut signed = unsigned;
        signed.next_checkpoint_seq = 6;
        signed.last_checkpoint_at = Some(tatarus_core::UnixMillis(9));
        signed.last_checkpoint_size = Some(0);
        assert!(signed.is_consistent());
        let mut behind = signed.clone();
        behind.resume_checkpoints(2, tatarus_core::UnixMillis(5));
        assert_eq!(behind.next_checkpoint_seq, 3);
        assert_eq!(behind.last_checkpoint_at, Some(tatarus_core::UnixMillis(9)));
        assert!(behind.resumes(&signed));
        // Not resumed: a checkpoint number beyond, a size still known, a
        // time stepped back, or another tree.
        let mut beyond = behind.clone();
        beyond.next_checkpoint_seq = 7;
        assert!(!beyond.resumes(&signed));
        let mut sized = behind.clone();
        sized.last_checkpoint_size = Some(0);
        assert!(!sized.resumes(&signed));
        let mut stepped = behind.clone();
        stepped.last_checkpoint_at = Some(tatarus_core::UnixMillis(8));
        assert!(!stepped.resumes(&signed));
        let mut other = behind;
        other.next_seq = 2;
        assert!(!other.resumes(&signed));
    }

    #[test]
    fn segment_names_round_trip_and_nothing_else_parses() {
        assert_eq!(segment_name(1), "00000000000000000001.spool");
        assert_eq!(parse_segment_name(&segment_name(1)), Some(1));
        assert_eq!(parse_segment_name(&segment_name(u64::MAX)), Some(u64::MAX));
        for name in [
            "00000000000000000000.spool",
            "0000000000000000001.spool",
            "000000000000000000001.spool",
            "0000000000000000000a.spool",
            "00000000000000000001.spool.tmp",
            "00000000000000000001",
            "+0000000000000000001.spool",
            "lost+found",
        ] {
            assert_eq!(parse_segment_name(name), None, "{name}");
        }
    }
}
