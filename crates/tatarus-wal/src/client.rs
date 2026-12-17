//! The quorum client: how a writer makes a record durable on enough
//! replicas before it acts.
//!
//! "No record, no action." [`WalClient::append`] sends one record to every
//! replica at once and returns [`Durable`] as soon as a quorum has
//! acknowledged **the same digest**, each replica counted once, inside the
//! deadline. At the deadline, or as soon as a quorum can no longer be
//! reached, it returns [`WalError::NoQuorum`], which a caller turns into a
//! `503` before anything has run ([`WalError::reason`]).
//!
//! # What counts as an acknowledgement
//!
//! An acknowledgement counts only if all of these hold:
//!
//! - it arrived before the deadline, judged when it is counted and not when
//!   it was sent;
//! - it names the digest of the record that was sent;
//! - the replica that gave it is the one the slot expects, by the SPIFFE ID
//!   the transport proved (for [`MtlsTransport`], the identity in the
//!   server's TLS certificate, not anything in the response body);
//! - its slot has not already answered, and no other slot's acknowledgement
//!   came from the same identity.
//!
//! Anything else is a failed slot. The strictness is the point: a count that
//! can be raised by a replica answering twice, or on behalf of another, is
//! not a quorum.
//!
//! # Quorum is a durability rule
//!
//! A quorum is not consensus (record 0010). Two replicas can hold a record
//! that the third lacks. The records are signed and idempotent, so a reader
//! takes the union of what the replicas hold.
//!
//! # Time
//!
//! The deadline is a monotonic duration measured from the call, not a
//! wall-clock comparison: nothing here depends on what the date is.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::limits::audit::WAL_WRITE_DEADLINE;
use tatarus_core::{Reason, Refusal, Sha256Digest, SpiffeId};
use tatarus_net::{
    Address, Client, ClientError, Destination, ExpectedServer, read_limited_within, server_identity,
};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::record::WalRecord;
use crate::wire::{
    AppendAck, AppendRequest, HEALTH_PATH, HealthReport, MAX_RESPONSE_BYTES, RECORDS_PATH,
    RESPONSE_LIMITS, ReadResponse,
};

/// The most replicas a configuration may name. Every append goes to all of
/// them at once.
pub const MAX_REPLICAS: usize = 9;

/// A future that can be sent between threads.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---- Configuration -------------------------------------------------------

/// One replica: where it is and who it must prove to be.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReplicaSpec {
    /// The address to connect to.
    pub address: Address,
    /// The SPIFFE ID the replica must prove.
    pub identity: SpiffeId,
}

/// Why a replication configuration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReplicationError {
    /// A quorum of fewer than two replicas is [`Replication::Single`], which
    /// must be chosen on purpose.
    #[error(
        "a quorum needs at least two replicas; a single replica is chosen as Replication::Single"
    )]
    TooFewReplicas,
    /// More replicas than [`MAX_REPLICAS`].
    #[error("more replicas than the limit")]
    TooManyReplicas,
    /// The quorum is zero, larger than the replicas, or not more than half
    /// of them. Two disjoint sets of replicas could then each hold a
    /// "quorum".
    #[error("the quorum is not a strict majority of the replicas")]
    NotAMajority,
    /// Two replicas share an address or an identity, so one replica could
    /// be counted twice.
    #[error("two replicas share an address or an identity")]
    DuplicateReplica,
}

/// The replicas of a quorum and how many must acknowledge. It can be made
/// only by [`QuorumSet::new`], which refuses a quorum that is not a strict
/// majority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumSet {
    replicas: Vec<ReplicaSpec>,
    quorum: usize,
}

impl QuorumSet {
    /// Checks and builds a quorum set.
    ///
    /// # Errors
    /// Returns [`ReplicationError`] for fewer than two or more than
    /// [`MAX_REPLICAS`] replicas, for a quorum that is zero, above the number
    /// of replicas or not a strict majority of them, and for replicas that
    /// share an address or an identity.
    pub fn new(replicas: Vec<ReplicaSpec>, quorum: usize) -> Result<Self, ReplicationError> {
        if replicas.len() < 2 {
            return Err(ReplicationError::TooFewReplicas);
        }
        if replicas.len() > MAX_REPLICAS {
            return Err(ReplicationError::TooManyReplicas);
        }
        if quorum == 0 || quorum > replicas.len() || quorum.saturating_mul(2) <= replicas.len() {
            return Err(ReplicationError::NotAMajority);
        }
        let identities: BTreeSet<&SpiffeId> = replicas.iter().map(|r| &r.identity).collect();
        let mut addresses: Vec<&Address> = replicas.iter().map(|r| &r.address).collect();
        addresses.sort_by_key(|address| address.to_string());
        addresses.dedup();
        if identities.len() != replicas.len() || addresses.len() != replicas.len() {
            return Err(ReplicationError::DuplicateReplica);
        }
        Ok(Self { replicas, quorum })
    }

    /// The replicas.
    #[must_use]
    pub fn replicas(&self) -> &[ReplicaSpec] {
        &self.replicas
    }

    /// How many must acknowledge.
    #[must_use]
    pub fn quorum(&self) -> usize {
        self.quorum
    }
}

/// How a writer replicates: on one replica, or on a quorum of them.
///
/// The standalone topology has one node and may run one replica with a
/// quorum of one. That is a weaker guarantee, a record lost with that disk
/// is lost, so it is a separate variant that has to be chosen, and the
/// client reports the mode it runs in ([`WalClient::mode`]) so that
/// receipts and the health report can say so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Replication {
    /// One replica, and its acknowledgement is the quorum.
    Single(ReplicaSpec),
    /// Several replicas, and a strict majority of them.
    Quorum(QuorumSet),
}

impl Replication {
    /// Replication on one replica.
    #[must_use]
    pub fn single(replica: ReplicaSpec) -> Self {
        Self::Single(replica)
    }

    /// Replication on `replicas` with `quorum` acknowledgements.
    ///
    /// # Errors
    /// As [`QuorumSet::new`].
    pub fn quorum(replicas: Vec<ReplicaSpec>, quorum: usize) -> Result<Self, ReplicationError> {
        Ok(Self::Quorum(QuorumSet::new(replicas, quorum)?))
    }

    /// The mode, for reporting.
    #[must_use]
    pub fn mode(&self) -> ReplicationMode {
        match self {
            Self::Single(_) => ReplicationMode::Single,
            Self::Quorum(set) => ReplicationMode::Quorum {
                replicas: set.replicas.len(),
                quorum: set.quorum,
            },
        }
    }

    pub(crate) fn replicas(&self) -> &[ReplicaSpec] {
        match self {
            Self::Single(replica) => std::slice::from_ref(replica),
            Self::Quorum(set) => &set.replicas,
        }
    }

    fn needed(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Quorum(set) => set.quorum,
        }
    }
}

/// The replication a client runs in, as it is reported in receipts and in
/// health.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ReplicationMode {
    /// One replica. A weaker guarantee than a quorum.
    Single,
    /// A quorum of replicas.
    Quorum {
        /// How many replicas the writer sends to.
        replicas: usize,
        /// How many must acknowledge.
        quorum: usize,
    },
}

impl fmt::Display for ReplicationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Single => f.write_str("single"),
            Self::Quorum { replicas, quorum } => write!(f, "quorum {quorum} of {replicas}"),
        }
    }
}

// ---- Transport -----------------------------------------------------------

/// An acknowledgement from one replica, as the transport vouches for it.
///
/// This is what a [`Transport`] says a replica answered, and a transport
/// builds one. It proves nothing by itself: the client counts one only if it
/// names the replica that was asked and the digest that was sent, and what
/// says a record is durable is a [`Durable`], which only
/// [`WalClient::append`] makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaAck {
    /// The replica that answered, by the identity the transport proved.
    pub replica: SpiffeId,
    /// The digest of the record the replica says it holds.
    pub digest: Sha256Digest,
    /// The position of the record on that replica's log.
    pub position: u64,
    /// Version of the access document the replica applied.
    pub access_version: u64,
    /// Digest of that access document.
    pub access_digest: Sha256Digest,
}

/// Why one replica did not acknowledge.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// The record carries no certificate chain, so no replica could accept
    /// it. Nothing was sent.
    #[error("the record carries no certificate chain")]
    NoChain,
    /// The request could not be written. Nothing was sent.
    #[error("the request cannot be written")]
    Encode,
    /// The exchange failed. [`ClientError::nothing_was_sent`] says whether
    /// the replica can have received the record.
    #[error(transparent)]
    Send(#[from] ClientError),
    /// The replica answered with a refusal.
    #[error("the replica refused with reason {0:?}")]
    Refused(Reason),
    /// The replica's answer was not a well-formed answer from the replica
    /// that was asked: a body that does not parse, or an identity that
    /// differs from the one the TLS session proved.
    #[error("the replica's answer was not acceptable")]
    BadResponse,
    /// The answer was not complete at the deadline.
    #[error("the answer was not complete at the deadline")]
    Deadline,
}

/// How the quorum logic reaches a replica. The production implementation is
/// [`MtlsTransport`]; the tests of the quorum logic use a scripted one.
pub trait Transport: Send + Sync + 'static {
    /// Sends `record` to `replica` and returns its acknowledgement, or why
    /// there is none. The future is dropped at `deadline` if it has not
    /// finished.
    fn append<'a>(
        &'a self,
        replica: &'a ReplicaSpec,
        record: &'a WalRecord,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<ReplicaAck, TransportError>>;
}

// ---- The tally -----------------------------------------------------------

#[derive(Debug)]
enum Slot {
    Waiting,
    Acked(ReplicaAck),
    Failed,
}

/// Where a tally stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TallyStatus {
    /// A quorum has acknowledged.
    Reached,
    /// More answers could still make a quorum.
    Pending,
    /// Too many replicas have failed for a quorum to be reached.
    Impossible,
}

/// The count of acknowledgements. It is the one place that decides what is
/// counted, and it has no clock and no I/O so that it can be tested alone.
#[derive(Debug)]
pub(crate) struct QuorumTally {
    digest: Sha256Digest,
    expected: Vec<SpiffeId>,
    quorum: usize,
    slots: Vec<Slot>,
    required_access: Option<(u64, Sha256Digest)>,
}

impl QuorumTally {
    /// A tally for a record with `digest`, over replicas whose identities
    /// are `expected`, in slot order.
    pub(crate) fn new(
        digest: Sha256Digest,
        expected: Vec<SpiffeId>,
        quorum: usize,
        required_access: Option<(u64, Sha256Digest)>,
    ) -> Self {
        let slots = expected.iter().map(|_| Slot::Waiting).collect();
        Self {
            digest,
            expected,
            quorum,
            slots,
            required_access,
        }
    }

    /// Records an acknowledgement from `slot`. It counts only if the slot is
    /// still waiting, the digest is the record's, the replica is the one the
    /// slot expects and no other slot has acknowledged as that replica. An
    /// acknowledgement that does not count fails the slot: a replica that
    /// answers wrongly is not one to wait for.
    pub(crate) fn ack(&mut self, slot: usize, ack: ReplicaAck) {
        let access_ok = self.required_access.is_none_or(|(version, digest)| {
            ack.access_version == version && ack.access_digest == digest
        });
        let counts = access_ok
            && ack.digest == self.digest
            && self.expected.get(slot) == Some(&ack.replica)
            && !self
                .slots
                .iter()
                .any(|other| matches!(other, Slot::Acked(held) if held.replica == ack.replica));
        match self.slots.get_mut(slot) {
            Some(entry @ Slot::Waiting) => {
                *entry = if counts {
                    Slot::Acked(ack)
                } else {
                    Slot::Failed
                };
            }
            // A slot that has answered does not answer again, and a slot
            // that does not exist cannot.
            Some(Slot::Acked(_) | Slot::Failed) | None => {}
        }
    }

    /// Records that `slot` failed. A slot that has acknowledged keeps its
    /// acknowledgement.
    pub(crate) fn fail(&mut self, slot: usize) {
        if let Some(entry @ Slot::Waiting) = self.slots.get_mut(slot) {
            *entry = Slot::Failed;
        }
    }

    /// Records a failure that cannot be attributed to a slot, as a failure of
    /// the first slot still waiting. The count can only go down.
    pub(crate) fn fail_unattributed(&mut self) {
        if let Some(entry) = self.slots.iter_mut().find(|s| matches!(s, Slot::Waiting)) {
            *entry = Slot::Failed;
        }
    }

    /// How many acknowledgements count.
    pub(crate) fn acks(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| matches!(slot, Slot::Acked(_)))
            .count()
    }

    fn waiting(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| matches!(slot, Slot::Waiting))
            .count()
    }

    pub(crate) fn status(&self) -> TallyStatus {
        let acks = self.acks();
        if self.quorum > 0 && acks >= self.quorum {
            TallyStatus::Reached
        } else if acks.saturating_add(self.waiting()) >= self.quorum {
            TallyStatus::Pending
        } else {
            TallyStatus::Impossible
        }
    }

    fn into_acks(self) -> Vec<ReplicaAck> {
        self.slots
            .into_iter()
            .filter_map(|slot| match slot {
                Slot::Acked(ack) => Some(ack),
                Slot::Waiting | Slot::Failed => None,
            })
            .collect()
    }
}

// ---- The client ----------------------------------------------------------

/// A record that is durable on a quorum.
///
/// The fields are private and there is no constructor: a value of this type
/// exists only because [`WalClient::append`] counted a quorum of
/// acknowledgements for the record inside the deadline. Code that asks for a
/// `Durable` before it acts cannot be handed one that was written by hand.
///
/// What the value proves is what the client's [`Transport`] proved. A client
/// is built over any transport its caller gives it, and an acknowledgement
/// is as good as that transport: [`MtlsTransport`] returns one only from a
/// replica that proved its identity. So the type stops code from acting
/// without having asked, and does not stop a caller that builds its own
/// transport. Build the client once, from the deployment's configuration.
///
/// The literal does not compile:
///
/// ```compile_fail
/// use tatarus_core::Sha256Digest;
/// use tatarus_wal::{Durable, ReplicationMode};
///
/// let forged = Durable {
///     digest: Sha256Digest::from_bytes([0; 32]),
///     mode: ReplicationMode::Single,
///     acks: Vec::new(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Durable {
    digest: Sha256Digest,
    mode: ReplicationMode,
    acks: Vec<ReplicaAck>,
}

impl Durable {
    /// The digest of the record.
    #[must_use]
    pub fn digest(&self) -> Sha256Digest {
        self.digest
    }

    /// The replication the record was written under.
    #[must_use]
    pub fn mode(&self) -> ReplicationMode {
        self.mode
    }

    /// The acknowledgements that were counted: one per replica, each for
    /// [`digest`](Self::digest).
    #[must_use]
    pub fn acks(&self) -> &[ReplicaAck] {
        &self.acks
    }
}

/// Why the writer cannot say a record is durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WalError {
    /// A quorum did not acknowledge. The record may still be on some
    /// replicas, so a retry sends the same record: replicas hold a digest
    /// once.
    #[error("{acked} of the {needed} acknowledgements needed arrived")]
    NoQuorum {
        /// How many acknowledgements were counted.
        acked: usize,
        /// How many were needed.
        needed: usize,
        /// Why the wait ended.
        cause: NoQuorumCause,
    },
}

/// Why the wait for a quorum ended without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoQuorumCause {
    /// The deadline passed.
    Deadline,
    /// So many replicas failed that a quorum could not be reached, so the
    /// client did not wait for the deadline.
    TooManyFailures,
}

impl WalError {
    /// The reason the caller of the node is given: the record that must
    /// exist before the call runs could not be written, a `503`
    /// ([`Reason::RecordUnavailable`]). The call has not run.
    #[must_use]
    pub fn reason(&self) -> Reason {
        match self {
            Self::NoQuorum { .. } => Reason::RecordUnavailable,
        }
    }

    /// The refusal for a gate to return, at `stage`.
    #[must_use]
    pub fn refusal(&self, stage: tatarus_core::Stage) -> Refusal {
        Refusal::new(self.reason(), stage)
    }
}

/// Writes records to a quorum of replicas.
#[derive(Clone)]
pub struct WalClient {
    replication: Arc<Replication>,
    transport: Arc<dyn Transport>,
    deadline: Duration,
    /// When set, only acknowledgements of this access document count.
    access_requirement: Option<(u64, Sha256Digest)>,
}

impl fmt::Debug for WalClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalClient")
            .field("mode", &self.replication.mode())
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

impl WalClient {
    /// A client with the specification's deadline of 15 ms
    /// ([`WAL_WRITE_DEADLINE`]).
    #[must_use]
    pub fn new(replication: Replication, transport: Arc<dyn Transport>) -> Self {
        Self::with_deadline(replication, transport, WAL_WRITE_DEADLINE)
    }

    /// A client with another deadline. A deadline that is zero, or too long
    /// to add to the clock, makes every append fail.
    #[must_use]
    pub fn with_deadline(
        replication: Replication,
        transport: Arc<dyn Transport>,
        deadline: Duration,
    ) -> Self {
        Self {
            replication: Arc::new(replication),
            transport,
            deadline,
            access_requirement: None,
        }
    }

    /// Counts an acknowledgement only when it names this access document.
    ///
    /// A replica still applying an older document cannot complete the quorum,
    /// including when two of three replicas have not yet reloaded.
    #[must_use]
    pub fn require_access_document(mut self, version: u64, digest: Sha256Digest) -> Self {
        self.access_requirement = Some((version, digest));
        self
    }

    /// The replication this client runs in.
    #[must_use]
    pub fn mode(&self) -> ReplicationMode {
        self.replication.mode()
    }

    /// The deadline of an append.
    #[must_use]
    pub fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Makes `record` durable on a quorum.
    ///
    /// The record is sent to every replica at once. This returns as soon as a
    /// quorum has acknowledged the record's digest, and then the replicas
    /// that have not answered are left to finish; their answers are ignored.
    ///
    /// # Errors
    /// Returns [`WalError::NoQuorum`] when the deadline passes first, or as
    /// soon as too many replicas have failed for a quorum to be reached. It
    /// never returns `Ok` for fewer acknowledgements than the quorum.
    pub async fn append(&self, record: &WalRecord) -> Result<Durable, WalError> {
        let now = Instant::now();
        // A deadline that cannot be represented is no time at all.
        let deadline = now.checked_add(self.deadline).unwrap_or(now);
        let replicas = self.replication.replicas();
        let needed = self.replication.needed();
        let digest = record.digest();
        let mut tally = QuorumTally::new(
            digest,
            replicas.iter().map(|r| r.identity.clone()).collect(),
            needed,
            self.access_requirement,
        );
        let record = Arc::new(record.clone());
        let mut tasks: JoinSet<(usize, Result<ReplicaAck, TransportError>)> = JoinSet::new();
        for (slot, replica) in replicas.iter().enumerate() {
            let transport = self.transport.clone();
            let replica = replica.clone();
            let record = record.clone();
            tasks.spawn(async move {
                let call = transport.append(&replica, &record, deadline);
                let result = tokio::time::timeout_at(deadline, call)
                    .await
                    .unwrap_or(Err(TransportError::Deadline));
                (slot, result)
            });
        }
        let outcome = loop {
            match tally.status() {
                TallyStatus::Reached => break Ok(()),
                TallyStatus::Impossible => break Err(NoQuorumCause::TooManyFailures),
                TallyStatus::Pending => {}
            }
            match tokio::time::timeout_at(deadline, tasks.join_next()).await {
                Err(_elapsed) => break Err(NoQuorumCause::Deadline),
                // Every task has reported and the quorum was neither reached
                // nor ruled out, which cannot happen; it is a failure.
                Ok(None) => break Err(NoQuorumCause::TooManyFailures),
                Ok(Some(Ok((slot, result)))) => {
                    // An answer is counted at the moment it is read, and an
                    // answer read after the deadline is late whatever it says.
                    if Instant::now() > deadline {
                        break Err(NoQuorumCause::Deadline);
                    }
                    match result {
                        Ok(ack) => tally.ack(slot, ack),
                        Err(error) => {
                            tracing::debug!(%error, slot, "a replica did not acknowledge");
                            tally.fail(slot);
                        }
                    }
                }
                Ok(Some(Err(error))) => {
                    tracing::warn!(%error, "a replica task ended abnormally");
                    tally.fail_unattributed();
                }
            }
        };
        // The replicas that have not answered still get the record; each
        // task ends by the deadline. Their answers are not read.
        tasks.detach_all();
        match outcome {
            Ok(()) => Ok(Durable {
                digest,
                mode: self.replication.mode(),
                acks: tally.into_acks(),
            }),
            Err(cause) => Err(WalError::NoQuorum {
                acked: tally.acks(),
                needed,
                cause,
            }),
        }
    }
}

// ---- Mutual TLS transport -----------------------------------------------

/// The transport that talks to replicas over mutual TLS, pinning each
/// replica by its SPIFFE ID.
#[derive(Debug, Clone)]
pub struct MtlsTransport {
    client: Client,
}

impl MtlsTransport {
    /// A transport over `client`, which presents the caller's workload
    /// identity.
    #[must_use]
    pub fn new(client: Client) -> Self {
        Self { client }
    }

    /// Sends `request` to `replica` and returns the body of a `200` answer.
    /// Any other answer is read as a refusal. Returns the identity the
    /// server proved with the body.
    async fn exchange(
        &self,
        replica: &ReplicaSpec,
        request: Request<Full<Bytes>>,
        limit: usize,
        deadline: Instant,
    ) -> Result<(SpiffeId, Bytes), TransportError> {
        let destination = Destination {
            address: replica.address.clone(),
            expected: ExpectedServer::Exact(replica.identity.clone()),
        };
        let response = self
            .client
            .send_until(&destination, request, deadline)
            .await?;
        // The pin makes the identity the expected one. It is read from the
        // session again here so that the answer is judged by who gave it,
        // whatever the body says.
        let proved = server_identity(&response)
            .map(|peer| peer.spiffe_id().clone())
            .ok_or(TransportError::BadResponse)?;
        if proved != replica.identity {
            return Err(TransportError::BadResponse);
        }
        let status = response.status();
        let body = read_limited_within(response.into_body(), limit, deadline)
            .await
            .map_err(|error| match error {
                tatarus_net::BodyError::DeadlineExceeded => TransportError::Deadline,
                tatarus_net::BodyError::TooLarge { .. } | tatarus_net::BodyError::Read(_) => {
                    TransportError::BadResponse
                }
            })?;
        if status == StatusCode::OK {
            return Ok((proved, body));
        }
        let refusal: Refusal =
            parse_as(&body, &Limits::new(4096, 4, 64)).map_err(|_| TransportError::BadResponse)?;
        Err(TransportError::Refused(refusal.reason))
    }

    fn get(target: &str) -> Result<Request<Full<Bytes>>, TransportError> {
        Request::builder()
            .method(Method::GET)
            .uri(target)
            .body(Full::new(Bytes::new()))
            .map_err(|_| TransportError::Encode)
    }

    /// Reads a page of records from `replica`: those with a position after
    /// `after`.
    ///
    /// # Errors
    /// Returns [`TransportError`] when the replica cannot be reached, refuses,
    /// or answers with something that is not a page.
    pub async fn read_page(
        &self,
        replica: &ReplicaSpec,
        after: u64,
        limit: usize,
        deadline: Instant,
    ) -> Result<ReadResponse, TransportError> {
        let target = format!("{RECORDS_PATH}?after={after}&limit={limit}");
        let (_, body) = self
            .exchange(replica, Self::get(&target)?, MAX_RESPONSE_BYTES, deadline)
            .await?;
        parse_as(&body, &RESPONSE_LIMITS).map_err(|_| TransportError::BadResponse)
    }

    /// Reads the health report of `replica`.
    ///
    /// # Errors
    /// Returns [`TransportError`] when the replica cannot be reached, refuses
    /// (a replica that cannot write refuses), or answers with something that
    /// is not a health report.
    pub async fn health(
        &self,
        replica: &ReplicaSpec,
        deadline: Instant,
    ) -> Result<HealthReport, TransportError> {
        let (_, body) = self
            .exchange(replica, Self::get(HEALTH_PATH)?, 4096, deadline)
            .await?;
        let report: HealthReport =
            parse_as(&body, &Limits::new(4096, 4, 64)).map_err(|_| TransportError::BadResponse)?;
        if report.replica != replica.identity {
            return Err(TransportError::BadResponse);
        }
        Ok(report)
    }
}

impl Transport for MtlsTransport {
    fn append<'a>(
        &'a self,
        replica: &'a ReplicaSpec,
        record: &'a WalRecord,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<ReplicaAck, TransportError>> {
        Box::pin(async move {
            let chain = record.chain().ok_or(TransportError::NoChain)?;
            let body = canonical_bytes_of(&AppendRequest {
                envelope: record.envelope().clone(),
                node_chain: chain.as_ref().clone(),
            })
            .map_err(|_| TransportError::Encode)?;
            let request = Request::builder()
                .method(Method::POST)
                .uri(RECORDS_PATH)
                .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
                .body(Full::new(Bytes::from(body)))
                .map_err(|_| TransportError::Encode)?;
            let (proved, body) = self.exchange(replica, request, 4096, deadline).await?;
            let ack: AppendAck = parse_as(&body, &Limits::new(4096, 4, 64))
                .map_err(|_| TransportError::BadResponse)?;
            // The body names a replica as well, and it must be the one that
            // proved itself. The count uses the proved identity.
            if ack.replica != proved {
                return Err(TransportError::BadResponse);
            }
            Ok(ReplicaAck {
                replica: proved,
                digest: ack.digest,
                position: ack.position,
                access_version: ack.access_version,
                access_digest: ack.access_digest,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://dev.example/ns/wal/sa/replica-{n}")).unwrap()
    }

    fn digest(n: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([n; 32])
    }

    fn ack(replica: u8, digest_n: u8) -> ReplicaAck {
        ReplicaAck {
            access_version: 1,
            access_digest: digest(9),
            replica: id(replica),
            digest: digest(digest_n),
            position: 1,
        }
    }

    fn tally() -> QuorumTally {
        QuorumTally::new(digest(1), vec![id(0), id(1), id(2)], 2, None)
    }

    #[test]
    fn two_acknowledgements_for_the_digest_reach_a_quorum_of_two() {
        let mut t = tally();
        t.ack(0, ack(0, 1));
        assert_eq!(t.status(), TallyStatus::Pending);
        t.ack(2, ack(2, 1));
        assert_eq!(t.status(), TallyStatus::Reached);
        assert_eq!(t.acks(), 2);
    }

    #[test]
    fn one_slot_answering_twice_is_counted_once() {
        let mut t = tally();
        t.ack(0, ack(0, 1));
        t.ack(0, ack(0, 1));
        assert_eq!(t.acks(), 1);
        assert_eq!(t.status(), TallyStatus::Pending);
    }

    #[test]
    fn a_failure_after_an_acknowledgement_does_not_remove_it() {
        let mut t = tally();
        t.ack(0, ack(0, 1));
        t.fail(0);
        assert_eq!(t.acks(), 1);
    }

    #[test]
    fn an_acknowledgement_for_another_digest_does_not_count_and_fails_the_slot() {
        let mut t = tally();
        t.ack(0, ack(0, 9));
        assert_eq!(t.acks(), 0);
        // The slot is spent: a correct answer from it afterwards is ignored.
        t.ack(0, ack(0, 1));
        assert_eq!(t.acks(), 0);
    }

    #[test]
    fn an_acknowledgement_from_another_replica_than_the_slots_does_not_count() {
        let mut t = tally();
        t.ack(1, ack(0, 1));
        assert_eq!(t.acks(), 0);
    }

    #[test]
    fn one_replica_cannot_be_counted_in_two_slots() {
        // Even if two slots were configured with one identity, which the
        // configuration refuses, it would count once.
        let mut t = QuorumTally::new(digest(1), vec![id(0), id(0), id(2)], 2, None);
        t.ack(0, ack(0, 1));
        t.ack(1, ack(0, 1));
        assert_eq!(t.acks(), 1);
    }

    #[test]
    fn an_acknowledgement_for_a_slot_that_does_not_exist_is_ignored() {
        let mut t = tally();
        t.ack(7, ack(0, 1));
        assert_eq!(t.acks(), 0);
        assert_eq!(t.status(), TallyStatus::Pending);
    }

    #[test]
    fn two_failures_of_three_make_a_quorum_of_two_impossible() {
        let mut t = tally();
        t.ack(0, ack(0, 1));
        t.fail(1);
        assert_eq!(t.status(), TallyStatus::Pending);
        t.fail(2);
        assert_eq!(t.status(), TallyStatus::Impossible);
    }

    #[test]
    fn a_failure_that_cannot_be_attributed_only_lowers_the_count() {
        let mut t = tally();
        t.fail_unattributed();
        t.fail_unattributed();
        assert_eq!(t.status(), TallyStatus::Impossible);
    }

    #[test]
    fn a_quorum_of_zero_is_never_reached() {
        let t = QuorumTally::new(digest(1), vec![id(0)], 0, None);
        assert_ne!(t.status(), TallyStatus::Reached);
    }

    fn spec(n: u8, port: u16) -> ReplicaSpec {
        ReplicaSpec {
            address: Address::new("127.0.0.1", port).unwrap(),
            identity: id(n),
        }
    }

    fn three() -> Vec<ReplicaSpec> {
        vec![spec(0, 7001), spec(1, 7002), spec(2, 7003)]
    }

    #[test]
    fn a_strict_majority_is_accepted() {
        assert!(Replication::quorum(three(), 2).is_ok());
        assert!(Replication::quorum(three(), 3).is_ok());
        assert!(Replication::quorum(vec![spec(0, 1), spec(1, 2)], 2).is_ok());
    }

    #[test]
    fn a_quorum_that_is_not_a_strict_majority_is_refused() {
        assert_eq!(
            Replication::quorum(three(), 1).unwrap_err(),
            ReplicationError::NotAMajority
        );
        assert_eq!(
            Replication::quorum(three(), 0).unwrap_err(),
            ReplicationError::NotAMajority
        );
        assert_eq!(
            Replication::quorum(three(), 4).unwrap_err(),
            ReplicationError::NotAMajority
        );
        // Two of four is half, and two disjoint halves could both be "a quorum".
        let four = vec![spec(0, 1), spec(1, 2), spec(2, 3), spec(3, 4)];
        assert_eq!(
            Replication::quorum(four, 2).unwrap_err(),
            ReplicationError::NotAMajority
        );
    }

    #[test]
    fn a_quorum_of_one_replica_must_be_asked_for_as_single() {
        assert_eq!(
            Replication::quorum(vec![spec(0, 1)], 1).unwrap_err(),
            ReplicationError::TooFewReplicas
        );
        assert_eq!(
            Replication::single(spec(0, 1)).mode(),
            ReplicationMode::Single
        );
    }

    #[test]
    fn replicas_that_share_an_identity_or_an_address_are_refused() {
        assert_eq!(
            Replication::quorum(vec![spec(0, 1), spec(0, 2), spec(2, 3)], 2).unwrap_err(),
            ReplicationError::DuplicateReplica
        );
        assert_eq!(
            Replication::quorum(vec![spec(0, 1), spec(1, 1), spec(2, 3)], 2).unwrap_err(),
            ReplicationError::DuplicateReplica
        );
    }

    #[test]
    fn more_replicas_than_the_limit_are_refused() {
        let many: Vec<ReplicaSpec> = (0..10_u8).map(|n| spec(n, 9000 + u16::from(n))).collect();
        assert_eq!(
            Replication::quorum(many, 6).unwrap_err(),
            ReplicationError::TooManyReplicas
        );
    }

    #[test]
    fn the_mode_is_reported() {
        let quorum = Replication::quorum(three(), 2).unwrap();
        assert_eq!(
            quorum.mode(),
            ReplicationMode::Quorum {
                replicas: 3,
                quorum: 2
            }
        );
        assert_eq!(quorum.mode().to_string(), "quorum 2 of 3");
        assert_eq!(ReplicationMode::Single.to_string(), "single");
    }

    #[test]
    fn no_quorum_is_a_record_unavailable_refusal() {
        let error = WalError::NoQuorum {
            acked: 1,
            needed: 2,
            cause: NoQuorumCause::Deadline,
        };
        assert_eq!(error.reason(), Reason::RecordUnavailable);
        assert_eq!(error.reason().http_status(), 503);
    }

    #[test]
    fn acknowledgements_on_an_older_access_document_do_not_form_a_quorum() {
        let current = digest(2);
        let mut tally =
            QuorumTally::new(digest(1), vec![id(0), id(1), id(2)], 2, Some((5, current)));
        let mut old = ack(0, 1);
        old.access_version = 4;
        old.access_digest = digest(8);
        tally.ack(0, old);
        let mut also_old = ack(1, 1);
        also_old.access_version = 4;
        also_old.access_digest = digest(8);
        tally.ack(1, also_old);
        assert_eq!(tally.acks(), 0);
        assert_eq!(tally.status(), TallyStatus::Impossible);
        let mut newest = ack(2, 1);
        newest.access_version = 5;
        newest.access_digest = current;
        tally.ack(2, newest);
        assert_eq!(tally.acks(), 1);
        assert_eq!(tally.status(), TallyStatus::Impossible);
    }
}
