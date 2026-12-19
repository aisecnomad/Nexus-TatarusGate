//! The state document: what this process knows about the trees it serves.
//!
//! The sidecar's question names only the uid the agent runs as. This process
//! maps that uid to a delegation tree, and reads the tree's taint and kill
//! state and the node's revocation freshness, from one small JSON document:
//!
//! ```json
//! {
//!   "body": {
//!     "v": 1,
//!     "heartbeat_unix_ms": 1765532400000,
//!     "trees": [
//!       { "agent_uid": 20001, "txn": "del-99481a0c-3e12-4b77-88c1-0029a8f71c44",
//!         "taint": { "known": { "untrusted_content": false, "sensitive_data": false } },
//!         "killed": false }
//!     ]
//!   },
//!   "signature": "<128 lowercase hex characters: Ed25519 over the canonical body>"
//! }
//! ```
//!
//! `heartbeat_unix_ms` is the signed time of the last revocation heartbeat
//! the writer of the document verified. Its age, read against this process's
//! clock, is the node's place on the [`Freshness`] ladder: `Fresh` under
//! 2.5 s, `Warning` to 5 s, `Restricted` to 30 s, `SustainedPartition` to
//! 15 min, `Contained` beyond, and `Unverified` when there is no document or
//! the heartbeat lies further in the future than the configured skew, which
//! is at most [`MAX_FUTURE_SKEW`] (500 ms, `REV-115`). The writer therefore
//! has to refresh the document about once a second for the node to stay
//! `Fresh`; a writer that stops is a node that restricts itself.
//!
//! A tree the document lists is one the writer has seen under that
//! heartbeat, and so *live* in the ladder's sense unless `killed` is true.
//! `taint` is `{"known": {...}}`, `"assumed"` or `"unknown"`; the last two
//! are fully tainted when a decision is made.
//!
//! # Verification
//!
//! A [`Verifier::Signed`] state requires the signature and checks it with the
//! configured Ed25519 public key over the RFC 8785 canonical bytes of `body`.
//! A [`Verifier::Unsigned`] state requires instead that the file is a regular
//! file owned by the account this process runs as and not writable by group
//! or others, in a directory owned by that account and closed to group and
//! others: the only thing that then vouches for the document is who could
//! write it, or replace it in its directory. The file is opened without
//! following a symbolic link and without waiting on a named pipe, in both
//! modes. Either way the file is bounded to [`MAX_STATE_BYTES`] and the
//! document to [`MAX_STATE_TREES`] trees, read strictly (a duplicate member
//! is refused), and a document that fails any check leaves the previously
//! loaded one in place, where it ages on the ladder.
//!
//! # What this is not
//!
//! It is not the node's revocation replica. The workspace's replica
//! (`tatarus_revocation_state::revocation::Replica`) is fed by a live stream
//! from the Revocation service and needs the cluster's entry and freshness
//! keys and a transport; `tatarusctl watch --dir` is such a feed over a
//! socket directory. This process reads a document written by whatever holds
//! that replica, and trusts it exactly as far as its signature.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tatarus_canon::{EncodeError, Limits, ParseAsError, canonical_bytes_of, parse_as};
use tatarus_core::{Clock, SystemClock, TaintFlags, TaintView, Txn, UnixMillis};
use tatarus_crypto::{KeyError, PublicKey, SignError, SignatureAlgorithm, SigningKey};
use tatarus_engine::egress::{EgressState, TreeState};
use tatarus_revocation::Freshness;

/// The largest state document read, in bytes.
pub const MAX_STATE_BYTES: usize = 1024 * 1024;

/// The most trees one document may list.
pub const MAX_STATE_TREES: usize = 4096;

/// The version of the document this process reads.
pub const STATE_VERSION: u8 = 1;

/// How far ahead of this process's clock a heartbeat may be and still count:
/// the 500 ms that `REV-115` allows a node's clock to differ from the signed
/// heartbeat time. A larger configured skew is capped to this.
pub const MAX_FUTURE_SKEW: Duration = Duration::from_millis(500);

/// How the document is opened: no symbolic link at the last component (a
/// link is refused as not a regular file), no waiting on a named pipe (it
/// opens at once and is refused after the check of the handle), and no
/// terminal made the process's controlling terminal.
const OPEN_FLAGS: i32 = rustix::fs::OFlags::NOFOLLOW.bits().cast_signed()
    | rustix::fs::OFlags::NONBLOCK.bits().cast_signed()
    | rustix::fs::OFlags::NOCTTY.bits().cast_signed();

/// The length of an Ed25519 signature.
const SIGNATURE_BYTES: usize = 64;

/// The length of an Ed25519 public key.
const PUBLIC_KEY_BYTES: usize = 32;

/// How the document is parsed: its size, a shallow nesting and enough
/// values for the largest table.
const STATE_LIMITS: Limits = Limits::new(MAX_STATE_BYTES, 8, 1 << 17);

/// A tree's taint as the document spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintDoc {
    /// An authentic, current record was read.
    Known(TaintFlags),
    /// The writer could not reach the state store but the tree existed in a
    /// recent snapshot. Fully tainted for decisions.
    Assumed,
    /// No usable record. Fully tainted for decisions.
    Unknown,
}

impl From<TaintDoc> for TaintView {
    fn from(taint: TaintDoc) -> Self {
        match taint {
            TaintDoc::Known(flags) => Self::Known(flags),
            TaintDoc::Assumed => Self::Assumed,
            TaintDoc::Unknown => Self::Unknown,
        }
    }
}

impl From<TaintView> for TaintDoc {
    fn from(view: TaintView) -> Self {
        match view {
            TaintView::Known(flags) => Self::Known(flags),
            TaintView::Assumed => Self::Assumed,
            TaintView::Unknown => Self::Unknown,
        }
    }
}

/// One tree the document lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeEntry {
    /// The uid of the agent that serves the tree, as the sidecar reports it.
    pub agent_uid: u32,
    /// The tree's root delegation ID.
    pub txn: Txn,
    /// The tree's taint.
    pub taint: TaintDoc,
    /// Whether a verified kill covers the tree.
    pub killed: bool,
}

/// The signed part of the document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateBody {
    /// The document version: [`STATE_VERSION`].
    pub v: u8,
    /// The signed time of the last revocation heartbeat the writer verified,
    /// in milliseconds since the Unix epoch.
    pub heartbeat_unix_ms: u64,
    /// The trees this node serves, one per agent uid.
    pub trees: Vec<TreeEntry>,
}

/// The document as it is in the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateDocument {
    /// What is signed.
    pub body: StateBody,
    /// The Ed25519 signature over the canonical bytes of `body`, as lowercase
    /// hex. Absent in an unsigned document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl StateDocument {
    /// Signs `body` with `key`, which must be an Ed25519 key.
    ///
    /// # Errors
    /// Returns [`StateError::Key`] for a key of another algorithm and
    /// [`StateError::Encode`] or [`StateError::Sign`] when the body cannot be
    /// canonicalised or signed.
    pub fn sign(body: StateBody, key: &SigningKey) -> Result<Self, StateError> {
        if key.algorithm() != SignatureAlgorithm::Ed25519 {
            return Err(StateError::Key);
        }
        let canonical = canonical_bytes_of(&body)?;
        let signature = key.sign(&canonical)?;
        Ok(Self {
            body,
            signature: Some(hex::encode(signature)),
        })
    }

    /// A document with no signature, for a [`Verifier::Unsigned`] state.
    #[must_use]
    pub const fn unsigned(body: StateBody) -> Self {
        Self {
            body,
            signature: None,
        }
    }

    /// Compact JSON so even a full table of known taints fits [`MAX_STATE_BYTES`].
    ///
    /// # Errors
    /// Returns [`StateError::Encode`] when the document cannot be serialised,
    /// which a document built from these types never is.
    pub fn to_json(&self) -> Result<Vec<u8>, StateError> {
        serde_json::to_vec(self).map_err(|_| {
            StateError::Encode(EncodeError::Custom(
                "the state document could not be serialised".to_owned(),
            ))
        })
    }
}

/// What vouches for the document.
#[derive(Debug, Clone)]
pub enum Verifier {
    /// The signature, checked with this Ed25519 public key.
    Signed(PublicKey),
    /// Nothing but the file's owner and mode.
    Unsigned,
}

impl Verifier {
    /// A signed verifier from the 32 bytes of an Ed25519 public key as 64
    /// lowercase hex characters.
    ///
    /// # Errors
    /// Returns [`StateError::Key`] when the text is not such a key.
    pub fn from_hex_key(hex_key: &str) -> Result<Self, StateError> {
        let bytes = hex::decode(hex_key).map_err(|_| StateError::Key)?;
        if bytes.len() != PUBLIC_KEY_BYTES {
            return Err(StateError::Key);
        }
        let key = PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &bytes)?;
        Ok(Self::Signed(key))
    }
}

/// Why a document could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// The file could not be opened or read.
    #[error("could not read the state document {path:?}")]
    Io {
        /// The path from configuration.
        path: PathBuf,
        /// The operating system's error.
        #[source]
        source: io::Error,
    },
    /// The path is not a regular file.
    #[error("the state document {path:?} is not a regular file")]
    NotAFile {
        /// The path from configuration.
        path: PathBuf,
    },
    /// The file is longer than [`MAX_STATE_BYTES`].
    #[error("the state document is larger than {limit} bytes")]
    TooLarge {
        /// The limit.
        limit: usize,
    },
    /// An unsigned document is not owned by this process's account.
    #[error("an unsigned state document must be owned by the account running this process")]
    NotOwned,
    /// An unsigned document is writable by group or others.
    #[error("an unsigned state document must not be writable by group or others")]
    Writable,
    /// The directory of an unsigned document is not owned by this process's
    /// account.
    #[error(
        "the directory {path:?} of an unsigned state document must be owned by the account running this process"
    )]
    DirectoryNotOwned {
        /// The directory.
        path: PathBuf,
    },
    /// The directory of an unsigned document is writable by group or others.
    #[error(
        "the directory {path:?} of an unsigned state document must not be writable by group or others"
    )]
    DirectoryWritable {
        /// The directory.
        path: PathBuf,
    },
    /// The text is not a document of this shape.
    #[error("the state document does not parse")]
    Parse(#[source] ParseAsError),
    /// The document names another version.
    #[error("the state document is version {0}; this process reads version {STATE_VERSION}")]
    Version(u8),
    /// A signature is required and the document has none.
    #[error("the state document is not signed")]
    Unsigned,
    /// The signature is not 64 bytes of hex, or does not verify.
    #[error("the state document's signature does not verify")]
    Signature,
    /// The document lists more than [`MAX_STATE_TREES`] trees.
    #[error("the state document lists {count} trees; the limit is {limit}")]
    TooManyTrees {
        /// How many trees it lists.
        count: usize,
        /// The limit.
        limit: usize,
    },
    /// Two entries name the same agent uid.
    #[error("the state document lists agent uid {agent_uid} twice")]
    DuplicateAgent {
        /// The repeated uid.
        agent_uid: u32,
    },
    /// The heartbeat time does not fit a timestamp. The strict parser refuses
    /// integers beyond 2^53 - 1 first, so this is a second line.
    #[error("the state document's heartbeat time is out of range")]
    Heartbeat,
    /// A reload would move the last usable heartbeat backwards.
    #[error("the state document predates the last verified heartbeat")]
    OlderHeartbeat,
    /// The key is not an Ed25519 key.
    #[error("the key is not an Ed25519 key")]
    Key,
    /// The body could not be canonicalised.
    #[error("the state body could not be encoded")]
    Encode(#[source] EncodeError),
    /// The body could not be signed.
    #[error("the state body could not be signed")]
    Sign(#[source] SignError),
}

impl From<KeyError> for StateError {
    fn from(_: KeyError) -> Self {
        Self::Key
    }
}

impl From<EncodeError> for StateError {
    fn from(error: EncodeError) -> Self {
        Self::Encode(error)
    }
}

impl From<SignError> for StateError {
    fn from(error: SignError) -> Self {
        Self::Sign(error)
    }
}

/// What a loaded document amounts to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateSummary {
    /// How many trees the document lists.
    pub trees: usize,
    /// The heartbeat time the document carries.
    pub heartbeat: UnixMillis,
    /// The node's place on the ladder at the time of the summary.
    pub freshness: Freshness,
}

/// Monotonic timestamp source so unit tests can advance monotonic elapsed time
/// deterministically without sleeping or risking `Instant::checked_sub` underflow.
#[derive(Debug, Clone)]
enum MonotonicOrigin {
    System(Instant),
    #[cfg(test)]
    Manual {
        clock: std::sync::Arc<std::sync::atomic::AtomicU64>,
        loaded_ms: u64,
    },
}

impl MonotonicOrigin {
    fn elapsed(&self) -> Duration {
        match self {
            Self::System(instant) => instant.elapsed(),
            #[cfg(test)]
            Self::Manual { clock, loaded_ms } => Duration::from_millis(
                clock
                    .load(std::sync::atomic::Ordering::Relaxed)
                    .saturating_sub(*loaded_ms),
            ),
        }
    }
}

#[derive(Debug, Clone, Default)]
enum MonotonicSource {
    #[default]
    System,
    #[cfg(test)]
    Manual(std::sync::Arc<std::sync::atomic::AtomicU64>),
}

impl MonotonicSource {
    fn now(&self) -> MonotonicOrigin {
        match self {
            Self::System => MonotonicOrigin::System(Instant::now()),
            #[cfg(test)]
            Self::Manual(clock) => MonotonicOrigin::Manual {
                loaded_ms: clock.load(std::sync::atomic::Ordering::Relaxed),
                clock: std::sync::Arc::clone(clock),
            },
        }
    }
}

/// A verified document, ready to be read.
#[derive(Debug, Clone)]
struct Snapshot {
    trees: BTreeMap<u32, TreeState>,
    heartbeat: UnixMillis,
    loaded_at: MonotonicOrigin,
    initial_age: Duration,
    future_lead: Duration,
    unverified_at_load: bool,
}

/// The [`EgressState`] read from a document on disk.
#[derive(Debug)]
pub struct FileEgressState {
    path: PathBuf,
    verifier: Verifier,
    max_future_skew: Duration,
    clock: Box<dyn Clock>,
    monotonic: MonotonicSource,
    // Serialize the timer and SIGHUP readers from open through publication.
    // Decisions only take the snapshot lock and never wait on file I/O.
    last_heartbeat: Mutex<Option<UnixMillis>>,
    snapshot: RwLock<Option<Snapshot>>,
}

impl FileEgressState {
    /// A state read from `path`, vouched for by `verifier`, that treats a
    /// heartbeat more than `max_future_skew` ahead of this process's clock
    /// as unverified. A skew above [`MAX_FUTURE_SKEW`] is capped to it.
    /// Nothing is read until [`FileEgressState::reload`].
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, verifier: Verifier, max_future_skew: Duration) -> Self {
        Self {
            path: path.into(),
            verifier,
            max_future_skew: max_future_skew.min(MAX_FUTURE_SKEW),
            clock: Box::new(SystemClock),
            monotonic: MonotonicSource::System,
            last_heartbeat: Mutex::new(None),
            snapshot: RwLock::new(None),
        }
    }

    /// The same state reading `clock` instead of the system clock.
    #[must_use]
    pub fn with_clock(mut self, clock: Box<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[cfg(test)]
    #[must_use]
    fn with_manual_monotonic(
        mut self,
        monotonic: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        self.monotonic = MonotonicSource::Manual(monotonic);
        self
    }

    /// The path of the document.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads and verifies the document and makes it the one decisions use.
    ///
    /// # Errors
    /// Returns [`StateError`] when the document cannot be read or does not
    /// verify, or its heartbeat predates the last usable one loaded by
    /// this process. The previously loaded document, if any, stays in use.
    pub fn reload(&self) -> Result<StateSummary, StateError> {
        let mut last = self
            .last_heartbeat
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut snapshot = self.load()?;
        if last.is_some_and(|heartbeat| snapshot.heartbeat < heartbeat) {
            return Err(StateError::OlderHeartbeat);
        }
        let mut guard = self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(prev) = guard.as_ref()
            && prev.heartbeat == snapshot.heartbeat
        {
            // A same-heartbeat reload (timer tick, SIGHUP, or tree update) must
            // never reset monotonic elapsed age or extend future_lead after a
            // backward wall-clock step.
            let prev_elapsed = prev.loaded_at.elapsed();
            let prev_mono_age = prev
                .initial_age
                .saturating_add(prev_elapsed.saturating_sub(prev.future_lead));
            if prev_mono_age > snapshot.initial_age {
                snapshot.initial_age = prev_mono_age;
                snapshot.future_lead = Duration::ZERO;
            } else if snapshot.initial_age == Duration::ZERO {
                snapshot.future_lead = snapshot
                    .future_lead
                    .min(prev.future_lead.saturating_sub(prev_elapsed));
            }
        }
        let summary = StateSummary {
            trees: snapshot.trees.len(),
            heartbeat: snapshot.heartbeat,
            freshness: self.freshness_of(&snapshot),
        };
        // A document too far in the future must not prevent the writer
        // from correcting its clock. Keep the previous bound in that case.
        if summary.freshness != Freshness::Unverified {
            *last = Some(summary.heartbeat);
        }
        *guard = Some(snapshot);
        Ok(summary)
    }

    /// The loaded document, if any, as it stands now.
    #[must_use]
    pub fn summary(&self) -> Option<StateSummary> {
        let guard = self.snapshot.read().unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().map(|snapshot| StateSummary {
            trees: snapshot.trees.len(),
            heartbeat: snapshot.heartbeat,
            freshness: self.freshness_of(snapshot),
        })
    }

    fn load(&self) -> Result<Snapshot, StateError> {
        let bytes = self.read_file()?;
        let document: StateDocument = parse_as(&bytes, &STATE_LIMITS).map_err(StateError::Parse)?;
        if document.body.v != STATE_VERSION {
            return Err(StateError::Version(document.body.v));
        }
        self.verify(&document)?;
        let body = document.body;
        if body.trees.len() > MAX_STATE_TREES {
            return Err(StateError::TooManyTrees {
                count: body.trees.len(),
                limit: MAX_STATE_TREES,
            });
        }
        let heartbeat = i64::try_from(body.heartbeat_unix_ms)
            .map(UnixMillis)
            .map_err(|_| StateError::Heartbeat)?;
        let mut trees = BTreeMap::new();
        for entry in body.trees {
            let state = TreeState {
                txn: entry.txn,
                taint: entry.taint.into(),
                killed: entry.killed,
            };
            if trees.insert(entry.agent_uid, state).is_some() {
                return Err(StateError::DuplicateAgent {
                    agent_uid: entry.agent_uid,
                });
            }
        }
        let wall_now = self.clock.now();
        let loaded_at = self.monotonic.now();
        let unverified_at_load = heartbeat > wall_now.plus(self.max_future_skew);
        let (initial_age, future_lead) = if heartbeat > wall_now {
            (Duration::ZERO, heartbeat.since(wall_now))
        } else {
            (wall_now.since(heartbeat), Duration::ZERO)
        };
        Ok(Snapshot {
            trees,
            heartbeat,
            loaded_at,
            initial_age,
            future_lead,
            unverified_at_load,
        })
    }

    /// Opens the file and checks the handle, not the path: what is checked is
    /// what is read.
    fn read_file(&self) -> Result<Vec<u8>, StateError> {
        let io_error = |source| StateError::Io {
            path: self.path.clone(),
            source,
        };
        if matches!(self.verifier, Verifier::Unsigned) {
            self.check_directory()?;
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_FLAGS)
            .open(&self.path)
            .map_err(|source| {
                if source.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                    StateError::NotAFile {
                        path: self.path.clone(),
                    }
                } else {
                    io_error(source)
                }
            })?;
        let metadata = file.metadata().map_err(io_error)?;
        if !metadata.is_file() {
            return Err(StateError::NotAFile {
                path: self.path.clone(),
            });
        }
        let limit = u64::try_from(MAX_STATE_BYTES).unwrap_or(u64::MAX);
        if metadata.len() > limit {
            return Err(StateError::TooLarge {
                limit: MAX_STATE_BYTES,
            });
        }
        if matches!(self.verifier, Verifier::Unsigned) {
            if metadata.uid() != rustix::process::geteuid().as_raw() {
                return Err(StateError::NotOwned);
            }
            if metadata.mode() & 0o022 != 0 {
                return Err(StateError::Writable);
            }
        }
        let mut contents = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
        file.take(limit.saturating_add(1))
            .read_to_end(&mut contents)
            .map_err(io_error)?;
        if contents.len() > MAX_STATE_BYTES {
            return Err(StateError::TooLarge {
                limit: MAX_STATE_BYTES,
            });
        }
        Ok(contents)
    }

    /// An unsigned document is vouched for by who can write it, and anyone
    /// who can change its directory can replace the file: the directory must
    /// be owned by this account and closed to group and others.
    fn check_directory(&self) -> Result<(), StateError> {
        let parent = match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let metadata = fs::metadata(parent).map_err(|source| StateError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        if metadata.uid() != rustix::process::geteuid().as_raw() {
            return Err(StateError::DirectoryNotOwned {
                path: parent.to_path_buf(),
            });
        }
        if metadata.mode() & 0o022 != 0 {
            return Err(StateError::DirectoryWritable {
                path: parent.to_path_buf(),
            });
        }
        Ok(())
    }

    fn verify(&self, document: &StateDocument) -> Result<(), StateError> {
        let Verifier::Signed(key) = &self.verifier else {
            return Ok(());
        };
        let signature = document.signature.as_deref().ok_or(StateError::Unsigned)?;
        let mut bytes = [0u8; SIGNATURE_BYTES];
        hex::decode_to_slice(signature, &mut bytes).map_err(|_| StateError::Signature)?;
        let canonical = canonical_bytes_of(&document.body)?;
        key.verify(&canonical, &bytes)
            .map_err(|_| StateError::Signature)
    }

    fn freshness_of(&self, snapshot: &Snapshot) -> Freshness {
        let now = self.clock.now();
        if snapshot.unverified_at_load || snapshot.heartbeat > now.plus(self.max_future_skew) {
            // A heartbeat from the future is not one this clock can age. A
            // writer with a clock that far ahead, or a replayed document
            // meant for later, gets no credit for it.
            return Freshness::Unverified;
        }
        let wall_age = now.since(snapshot.heartbeat);
        let mono_age = snapshot.initial_age.saturating_add(
            snapshot
                .loaded_at
                .elapsed()
                .saturating_sub(snapshot.future_lead),
        );
        Freshness::at_gateway(Some(wall_age.max(mono_age)))
    }
}

impl EgressState for FileEgressState {
    fn snapshot(&self, agent_uid: u32) -> (Option<TreeState>, Freshness) {
        let guard = self.snapshot.read().unwrap_or_else(PoisonError::into_inner);
        let Some(snapshot) = guard.as_ref() else {
            return (None, Freshness::Unverified);
        };
        (
            snapshot.trees.get(&agent_uid).cloned(),
            self.freshness_of(snapshot),
        )
    }

    fn freshness(&self) -> Freshness {
        let guard = self.snapshot.read().unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().map_or(Freshness::Unverified, |snapshot| {
            self.freshness_of(snapshot)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use tatarus_core::ManualClock;

    use super::*;

    const HEARTBEAT: u64 = 1_765_532_400_000;

    fn body() -> StateBody {
        StateBody {
            v: STATE_VERSION,
            heartbeat_unix_ms: HEARTBEAT,
            trees: vec![
                TreeEntry {
                    agent_uid: 20_001,
                    txn: Txn::from_random([1; 16]),
                    taint: TaintDoc::Known(TaintFlags::CLEAN),
                    killed: false,
                },
                TreeEntry {
                    agent_uid: 20_002,
                    txn: Txn::from_random([2; 16]),
                    taint: TaintDoc::Unknown,
                    killed: true,
                },
            ],
        }
    }

    fn new_key() -> SigningKey {
        SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap()
    }

    fn clock_at(ms: i64) -> Box<dyn Clock> {
        let clock = ManualClock::default();
        clock.set(UnixMillis(ms));
        Box::new(clock)
    }

    fn write(dir: &Path, document: &StateDocument) -> PathBuf {
        let path = dir.join("state.json");
        fs::write(&path, document.to_json().unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn signed_state(dir: &Path, key: &SigningKey, body: StateBody, now_ms: i64) -> FileEgressState {
        let path = write(dir, &StateDocument::sign(body, key).unwrap());
        FileEgressState::new(
            path,
            Verifier::from_hex_key(&hex::encode(key.public_key().as_bytes())).unwrap(),
            Duration::from_secs(300),
        )
        .with_clock(clock_at(now_ms))
    }

    fn heartbeat_ms() -> i64 {
        i64::try_from(HEARTBEAT).unwrap()
    }

    #[test]
    fn a_signed_document_loads_and_is_read_through_the_port() {
        let dir = tempfile::tempdir().unwrap();
        let state = signed_state(
            dir.path(),
            &new_key(),
            body(),
            heartbeat_ms().saturating_add(1_000),
        );
        assert!(state.summary().is_none());
        assert_eq!(state.freshness(), Freshness::Unverified);
        assert!(state.tree(20_001).is_none());

        let summary = state.reload().unwrap();
        assert_eq!(summary.trees, 2);
        assert_eq!(summary.heartbeat, UnixMillis(heartbeat_ms()));
        assert_eq!(summary.freshness, Freshness::Fresh);
        assert_eq!(state.summary(), Some(summary));

        let clean = state.tree(20_001).unwrap();
        assert_eq!(clean.taint, TaintView::Known(TaintFlags::CLEAN));
        assert!(!clean.killed);
        let killed = state.tree(20_002).unwrap();
        assert_eq!(killed.taint, TaintView::Unknown);
        assert!(killed.killed);
        assert!(state.tree(20_003).is_none());
    }

    #[test]
    fn a_full_signed_state_fits_the_readers_byte_limit() {
        let dir = tempfile::tempdir().unwrap();
        let mut full = body();
        full.trees = (0..MAX_STATE_TREES)
            .map(|i| TreeEntry {
                agent_uid: 20_001_u32.saturating_add(u32::try_from(i).unwrap()),
                txn: Txn::from_random(u128::try_from(i).unwrap().to_be_bytes()),
                taint: TaintDoc::Known(TaintFlags::CLEAN),
                killed: false,
            })
            .collect();
        let state = signed_state(dir.path(), &new_key(), full, heartbeat_ms());
        assert_eq!(state.reload().unwrap().trees, MAX_STATE_TREES);
    }

    #[test]
    fn an_older_heartbeat_cannot_replace_a_kill() {
        let dir = tempfile::tempdir().unwrap();
        let key = new_key();
        let state = signed_state(dir.path(), &key, body(), heartbeat_ms());
        state.reload().unwrap();

        // A tree may change before the writer sees another heartbeat.
        let mut killed = body();
        killed.trees[0].killed = true;
        write(dir.path(), &StateDocument::sign(killed, &key).unwrap());
        let latest = state.reload().unwrap();
        assert!(state.tree(20_001).unwrap().killed);

        let mut old = body();
        old.heartbeat_unix_ms = HEARTBEAT - 1;
        write(dir.path(), &StateDocument::sign(old, &key).unwrap());
        assert!(matches!(state.reload(), Err(StateError::OlderHeartbeat)));
        assert_eq!(state.summary(), Some(latest));
        assert!(state.tree(20_001).unwrap().killed);
    }

    #[test]
    fn the_heartbeat_age_walks_the_ladder() {
        let dir = tempfile::tempdir().unwrap();
        let key = new_key();
        let cases = [
            (0, Freshness::Fresh),
            (2_499, Freshness::Fresh),
            (2_500, Freshness::Warning),
            (5_000, Freshness::Restricted),
            (30_000, Freshness::SustainedPartition),
            (15 * 60 * 1_000, Freshness::Contained),
            (24 * 60 * 60 * 1_000, Freshness::Contained),
        ];
        for (age, expected) in cases {
            let state = signed_state(dir.path(), &key, body(), heartbeat_ms().saturating_add(age));
            state.reload().unwrap();
            assert_eq!(state.freshness(), expected, "age {age} ms");
        }
    }

    #[test]
    fn a_heartbeat_ahead_of_the_clock_by_more_than_500_ms_is_unverified() {
        let dir = tempfile::tempdir().unwrap();
        let key = new_key();
        // `signed_state` asks for a skew of 300 s; it is capped to 500 ms.
        for (ahead_ms, expected) in [
            (0, Freshness::Fresh),
            (400, Freshness::Fresh),
            (500, Freshness::Fresh),
            (501, Freshness::Unverified),
            (5_000, Freshness::Unverified),
            (240_000, Freshness::Unverified),
        ] {
            let state = signed_state(
                dir.path(),
                &key,
                body(),
                heartbeat_ms().saturating_sub(ahead_ms),
            );
            state.reload().unwrap();
            assert_eq!(state.freshness(), expected, "{ahead_ms} ms ahead");
        }

        // A corrected, usable clock can recover from the unverified document.
        let beyond_skew =
            signed_state(dir.path(), &key, body(), heartbeat_ms().saturating_sub(501));
        beyond_skew.reload().unwrap();
        assert_eq!(beyond_skew.freshness(), Freshness::Unverified);
        let mut corrected = body();
        corrected.heartbeat_unix_ms = HEARTBEAT - 501;
        write(dir.path(), &StateDocument::sign(corrected, &key).unwrap());
        assert_eq!(beyond_skew.reload().unwrap().freshness, Freshness::Fresh);
    }

    #[test]
    fn a_skew_below_the_cap_is_the_one_applied() {
        let dir = tempfile::tempdir().unwrap();
        let key = new_key();
        for (skew_ms, ahead_ms, expected) in [
            (0, 0, Freshness::Fresh),
            (0, 1, Freshness::Unverified),
            (100, 100, Freshness::Fresh),
            (100, 101, Freshness::Unverified),
            (500, 500, Freshness::Fresh),
        ] {
            let path = write(dir.path(), &StateDocument::sign(body(), &key).unwrap());
            let verifier =
                Verifier::from_hex_key(&hex::encode(key.public_key().as_bytes())).unwrap();
            let state = FileEgressState::new(path, verifier, Duration::from_millis(skew_ms))
                .with_clock(clock_at(heartbeat_ms().saturating_sub(ahead_ms)));
            state.reload().unwrap();
            assert_eq!(
                state.freshness(),
                expected,
                "a skew of {skew_ms} ms and a heartbeat {ahead_ms} ms ahead"
            );
        }
    }

    #[test]
    fn a_bad_signature_or_the_wrong_key_is_refused_and_the_old_document_kept() {
        let dir = tempfile::tempdir().unwrap();
        let key = new_key();
        let state = signed_state(dir.path(), &key, body(), heartbeat_ms());
        state.reload().unwrap();

        // Another key.
        let other = StateDocument::sign(body(), &new_key()).unwrap();
        write(dir.path(), &other);
        assert!(matches!(state.reload(), Err(StateError::Signature)));
        assert_eq!(
            state.summary().unwrap().trees,
            2,
            "the old document is kept"
        );

        // A tampered body under the right signature.
        let mut tampered = StateDocument::sign(body(), &key).unwrap();
        tampered.body.trees[1].killed = false;
        write(dir.path(), &tampered);
        assert!(matches!(state.reload(), Err(StateError::Signature)));
        assert!(state.tree(20_002).unwrap().killed);

        // No signature at all.
        write(dir.path(), &StateDocument::unsigned(body()));
        assert!(matches!(state.reload(), Err(StateError::Unsigned)));

        // Not hex.
        let mut garbled = StateDocument::sign(body(), &key).unwrap();
        garbled.signature = Some("zz".repeat(64));
        write(dir.path(), &garbled);
        assert!(matches!(state.reload(), Err(StateError::Signature)));
    }

    #[test]
    fn an_unsigned_state_requires_a_private_file_owned_by_this_account() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), &StateDocument::unsigned(body()));
        let state = FileEgressState::new(&path, Verifier::Unsigned, Duration::from_secs(300))
            .with_clock(clock_at(heartbeat_ms()));
        assert_eq!(state.reload().unwrap().trees, 2);

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            state.reload().unwrap().trees,
            2,
            "group and world readable is fine"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(state.reload(), Err(StateError::Writable)));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o620)).unwrap();
        assert!(matches!(state.reload(), Err(StateError::Writable)));

        // A signed document in unsigned mode is read without its signature
        // being looked at: the file's owner vouches for it.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        write(
            dir.path(),
            &StateDocument::sign(body(), &new_key()).unwrap(),
        );
        assert_eq!(state.reload().unwrap().trees, 2);
    }

    #[test]
    fn the_document_is_bounded_and_strict() {
        let dir = tempfile::tempdir().unwrap();
        let key = new_key();
        let verifier = Verifier::from_hex_key(&hex::encode(key.public_key().as_bytes())).unwrap();
        let state = |name: &str, text: &[u8]| {
            let path = dir.path().join(name);
            fs::write(&path, text).unwrap();
            FileEgressState::new(path, verifier.clone(), Duration::from_secs(300))
        };

        assert!(matches!(
            FileEgressState::new(dir.path().join("absent"), verifier.clone(), Duration::ZERO)
                .reload(),
            Err(StateError::Io { .. })
        ));
        assert!(matches!(
            FileEgressState::new(dir.path(), verifier.clone(), Duration::ZERO).reload(),
            Err(StateError::Io { .. } | StateError::NotAFile { .. })
        ));
        assert!(matches!(
            state("empty", b"").reload(),
            Err(StateError::Parse(_))
        ));
        assert!(matches!(
            state("array", b"[]").reload(),
            Err(StateError::Parse(_))
        ));
        let large = vec![b' '; MAX_STATE_BYTES.saturating_add(1)];
        assert!(matches!(
            state("large", &large).reload(),
            Err(StateError::TooLarge { .. })
        ));

        let mut wrong_version = body();
        wrong_version.v = 2;
        let wrong_version = StateDocument::sign(wrong_version, &key).unwrap();
        assert!(matches!(
            state("version", &wrong_version.to_json().unwrap()).reload(),
            Err(StateError::Version(2))
        ));

        let mut duplicate = body();
        duplicate.trees.push(duplicate.trees[0].clone());
        let duplicate = StateDocument::sign(duplicate, &key).unwrap();
        assert!(matches!(
            state("duplicate", &duplicate.to_json().unwrap()).reload(),
            Err(StateError::DuplicateAgent { agent_uid: 20_001 })
        ));

        let mut many = body();
        many.trees = (0..=MAX_STATE_TREES)
            .map(|i| TreeEntry {
                agent_uid: u32::try_from(i).unwrap(),
                txn: Txn::from_random([7; 16]),
                taint: TaintDoc::Unknown,
                killed: false,
            })
            .collect();
        let many = StateDocument::sign(many, &key).unwrap();
        assert!(matches!(
            state("many", &many.to_json().unwrap()).reload(),
            Err(StateError::TooManyTrees { .. })
        ));

        // Canonical JSON holds no integer beyond 2^53 - 1, so a heartbeat
        // that would not fit a timestamp can be neither signed nor parsed.
        let mut far = body();
        far.heartbeat_unix_ms = u64::MAX;
        assert!(matches!(
            StateDocument::sign(far, &key),
            Err(StateError::Encode(_))
        ));
        let too_big = br#"{"body":{"v":1,"heartbeat_unix_ms":18446744073709551615,"trees":[]}}"#;
        assert!(matches!(
            state("too-big", too_big).reload(),
            Err(StateError::Parse(_))
        ));

        // A member this version does not know, and a duplicate member, are
        // refused by the strict parser before any signature is looked at.
        let signed = StateDocument::sign(body(), &key).unwrap();
        let mut json: serde_json::Value =
            serde_json::from_slice(&signed.to_json().unwrap()).unwrap();
        json["body"]["extra"] = serde_json::json!(1);
        assert!(matches!(
            state("extra", &serde_json::to_vec(&json).unwrap()).reload(),
            Err(StateError::Parse(_))
        ));
        let duplicated_member = br#"{"body":{"v":1,"v":1,"heartbeat_unix_ms":1,"trees":[]}}"#;
        assert!(matches!(
            state("dup-member", duplicated_member).reload(),
            Err(StateError::Parse(_))
        ));
    }

    #[test]
    fn keys_are_checked_when_the_verifier_is_built() {
        assert!(matches!(
            Verifier::from_hex_key("not hex"),
            Err(StateError::Key)
        ));
        assert!(matches!(
            Verifier::from_hex_key(&"ab".repeat(31)),
            Err(StateError::Key)
        ));
        // An all-zero key is a small-order point and refused by the provider.
        assert!(matches!(
            Verifier::from_hex_key(&"00".repeat(32)),
            Err(StateError::Key)
        ));
        let p256 = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        assert!(matches!(
            StateDocument::sign(body(), &p256),
            Err(StateError::Key)
        ));
    }

    #[test]
    fn taint_round_trips_through_the_document_form() {
        for view in [
            TaintView::Known(TaintFlags::CLEAN),
            TaintView::Known(TaintFlags::ALL),
            TaintView::Assumed,
            TaintView::Unknown,
        ] {
            let doc: TaintDoc = view.into();
            let text = serde_json::to_string(&doc).unwrap();
            let back: TaintDoc = serde_json::from_str(&text).unwrap();
            assert_eq!(TaintView::from(back), view, "{text}");
        }
        assert_eq!(
            serde_json::to_value(TaintDoc::Assumed).unwrap(),
            serde_json::json!("assumed")
        );
        assert_eq!(
            serde_json::to_value(TaintDoc::Known(TaintFlags::CLEAN)).unwrap(),
            serde_json::json!({ "known": { "untrusted_content": false, "sensitive_data": false } })
        );
    }

    #[test]
    fn a_symbolic_link_and_a_named_pipe_are_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let key = new_key();
        let state = signed_state(dir.path(), &key, body(), heartbeat_ms());
        let path = dir.path().join("state.json");

        // The document is elsewhere and the configured path links to it.
        let real = dir.path().join("real.json");
        fs::rename(&path, &real).unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        assert!(matches!(state.reload(), Err(StateError::NotAFile { .. })));

        // A named pipe must not make the reader wait for a writer.
        fs::remove_file(&path).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &path,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let state = std::sync::Arc::new(state);
        let reader = std::sync::Arc::clone(&state);
        std::thread::spawn(move || {
            let _sent = sender.send(reader.reload().map(|_| ()));
        });
        let outcome = receiver.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(matches!(outcome, Err(StateError::NotAFile { .. })));
    }

    #[test]
    fn an_unsigned_state_needs_a_directory_that_only_its_owner_can_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), &StateDocument::unsigned(body()));
        let state = FileEgressState::new(&path, Verifier::Unsigned, Duration::ZERO)
            .with_clock(clock_at(heartbeat_ms()));
        assert_eq!(state.reload().unwrap().trees, 2);

        for mode in [0o770, 0o702, 0o777] {
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(state.reload(), Err(StateError::DirectoryWritable { .. })),
                "mode {mode:o}"
            );
        }
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            state.reload().unwrap().trees,
            2,
            "a directory others can read is fine"
        );

        // A signed state does not look at the directory: the signature vouches.
        let key = new_key();
        let signed = signed_state(dir.path(), &key, body(), heartbeat_ms());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(signed.reload().unwrap().trees, 2);
    }

    #[test]
    fn monotonic_elapsed_time_prevents_backward_clock_step_from_rejuvenating_snapshot() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

        #[derive(Debug)]
        struct SharedClock(Arc<AtomicI64>);

        impl Clock for SharedClock {
            fn now(&self) -> UnixMillis {
                UnixMillis(self.0.load(Ordering::Relaxed))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let key = new_key();
        let path = write(dir.path(), &StateDocument::sign(body(), &key).unwrap());
        let wall = Arc::new(AtomicI64::new(heartbeat_ms().saturating_add(100)));
        let mono = Arc::new(AtomicU64::new(1_000));
        let verifier = Verifier::from_hex_key(&hex::encode(key.public_key().as_bytes())).unwrap();

        let state = FileEgressState::new(path, verifier, MAX_FUTURE_SKEW)
            .with_clock(Box::new(SharedClock(Arc::clone(&wall))))
            .with_manual_monotonic(Arc::clone(&mono));
        assert_eq!(state.reload().unwrap().freshness, Freshness::Fresh);

        // 6 seconds of monotonic time elapse, while NTP steps the wall clock backward
        // to `heartbeat + 200 ms`. Monotonic age is 100 + 6,000 = 6,100 ms -> Restricted.
        mono.store(7_000, Ordering::Relaxed);
        wall.store(heartbeat_ms().saturating_add(200), Ordering::Relaxed);
        assert_eq!(state.freshness(), Freshness::Restricted);

        // Reloading the same-heartbeat document on disk (timer tick / SIGHUP) must
        // preserve the monotonic aging floor rather than rejuvenating back to Fresh.
        assert_eq!(state.reload().unwrap().freshness, Freshness::Restricted);
        assert_eq!(state.freshness(), Freshness::Restricted);

        // Stepping wall clock backward past `heartbeat - 501 ms` fails closed to Unverified.
        wall.store(heartbeat_ms().saturating_sub(501), Ordering::Relaxed);
        assert_eq!(state.freshness(), Freshness::Unverified);

        // Reloading during the backward wall-clock excursion and then stepping forward
        // to `heartbeat + 100 ms` must NOT clear the monotonic aging floor back to Fresh.
        assert_eq!(state.reload().unwrap().freshness, Freshness::Unverified);
        wall.store(heartbeat_ms().saturating_add(100), Ordering::Relaxed);
        assert_eq!(state.reload().unwrap().freshness, Freshness::Restricted);
        assert_eq!(state.freshness(), Freshness::Restricted);
    }
}
