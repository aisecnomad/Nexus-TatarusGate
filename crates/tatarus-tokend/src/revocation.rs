//! The revocation list the Token Service consults before every mint (`REV-012`, `REV-013`).
//!
//! The service holds a [`RevocationSet`] and reads it
//! synchronously on the mint path. This module keeps that set equal to the verified list of the
//! Revocation service, and refuses to hand it out when the evidence that it is current is too old
//! for the kind of mint asked for.
//!
//! # What is verified
//!
//! The list is read by a [`Replica`]: every entry
//! is checked against the authority's pinned key and chained to the one before it, and a freshness
//! heartbeat counts only when it is signed by the distinct freshness key and names the replica's
//! own head. The set is built from the entries the replica accepted and from nothing else.
//!
//! # Fail-closed
//!
//! - A kill whose selector cannot be read as the identifier of its kind is not dropped. It
//!   poisons the view, and every mint is refused until the process is restarted with a reader
//!   that understands it. A kill that is ignored is a revocation that does not happen.
//! - The Token Service has no partition mode. A mint writes: it records itself on the Receipt
//!   WAL, spends an approval, reserves a cumulative limit. The ladder of the Revocation service
//!   ([`tatarus_revocation::Freshness`]) lets an additive write on a live tree go on for fifteen
//!   minutes after the heartbeat is lost, but that is a decision about calls, taken at the
//!   enforcement point, which knows the call's effect. The mint does not know it, so it takes the
//!   rule of a path with no partition mode: once the heartbeat is older than the budget, nothing
//!   is minted ([`Freshness::permits_without_stale_writes`], `docs/release-contract.md`). The
//!   cost is that a read on a live tree stops at its next mint, at most one token life later
//!   than the enforcement point would have stopped it.
//! - Kills are only ever added. A persistent kill cannot be downgraded and no entry lifts one
//!   (`REV-059` lifts take two people and a new journal), so a set that is only added to is exact.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use tatarus_core::{BackendName, Namespace, PodUid, SpiffeId, Subject, Txn, UnixMillis};
use tatarus_revocation::Freshness;
use tatarus_revocation_state::revocation::{
    Head, Heartbeat, Kill, Kind, Record, Replica, Selector,
};
use tatarus_token_service::{RevocationSelector, RevocationSet};

/// The revocation evidence cannot clear a mint now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the revocation list cannot clear this mint")]
pub struct StaleRevocation;

/// Where the mint path gets the revocation set from.
pub trait RevocationSource: Send + Sync {
    /// The set to check a mint against, or [`StaleRevocation`].
    ///
    /// The endpoint calls this while it holds the service's lock, so that no mint is cleared by
    /// a set that is older than the mint. An implementation answers from memory and never waits
    /// for I/O: every other request waits while it runs.
    ///
    /// # Errors
    /// [`StaleRevocation`] when the heartbeat is older than the freshness budget, when none was
    /// ever verified for the current head, or when an entry could not be read.
    fn current(&self) -> Result<Arc<RevocationSet>, StaleRevocation>;
}

/// Why an entry or heartbeat was not accepted. The replica's own error carries the reason.
#[derive(Debug, thiserror::Error)]
#[error("the revocation replica refused it: {0}")]
pub struct ViewError(#[from] anyhow::Error);

struct Inner {
    replica: Replica,
    set: Arc<RevocationSet>,
    unreadable: bool,
}

/// The verified list and the set built from it.
pub struct ReplicaView {
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for ReplicaView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplicaView").finish_non_exhaustive()
    }
}

impl ReplicaView {
    /// A view over `replica`, which has verified nothing yet unless it was given a head.
    #[must_use]
    pub fn new(replica: Replica) -> Self {
        Self {
            inner: Mutex::new(Inner {
                replica,
                set: Arc::new(RevocationSet::new()),
                unreadable: false,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic while the lock was held leaves state nobody can vouch for. The guard is taken
        // anyway so the view can still say so: `current` refuses from a poisoned lock.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The last cursor the replica verified: where a stream resumes.
    #[must_use]
    pub fn head(&self) -> Head {
        self.lock().replica.head().clone()
    }

    /// Verifies the next entry and adds its kill to the set.
    ///
    /// # Errors
    /// [`ViewError`] when the replica refuses the entry: wrong chain, wrong signature, a
    /// downgrade. The set is unchanged. An entry the replica accepts but whose selector this
    /// module cannot read poisons the view instead of failing here.
    pub fn apply_entry(&self, record: &Record<Kill>) -> Result<(), ViewError> {
        let mut inner = self.lock();
        inner.replica.apply_entry(record)?;
        match selector_of(&record.body.payload) {
            Some(selector) => {
                // During replay no mint holds a snapshot. Copy only when
                // another reader still owns the previous immutable set.
                Arc::make_mut(&mut inner.set).insert(selector);
            }
            None => {
                // The authority refuses such an entry at admission, so this is a
                // journal written before it did. The kind is not a secret and
                // tells the operator which entry to look for.
                tracing::error!(
                    kind = ?record.body.payload.selector.kind,
                    "a verified revocation entry names an identifier of a form this service \
                     cannot read; refusing all mints until the journal is replaced (REV-059)"
                );
                inner.unreadable = true;
            }
        }
        Ok(())
    }

    /// Accepts a freshness heartbeat for the verified head.
    ///
    /// # Errors
    /// [`ViewError`] when the heartbeat is not signed by the freshness key, is not for this head,
    /// is not newer than the last, or is skewed from the local clock.
    pub fn apply_heartbeat(
        &self,
        heartbeat: &Heartbeat,
        local_unix_ms: u64,
        observed_at: Instant,
    ) -> Result<(), ViewError> {
        self.lock()
            .replica
            .apply_heartbeat(heartbeat, local_unix_ms, observed_at)?;
        Ok(())
    }

    /// Discards the freshness proof, as after a stream that ended in an error.
    pub fn require_fresh_heartbeat(&self) {
        self.lock().replica.require_fresh_heartbeat();
    }

    /// Whether a mint could be cleared now.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.current().is_ok()
    }
}

impl RevocationSource for ReplicaView {
    fn current(&self) -> Result<Arc<RevocationSet>, StaleRevocation> {
        let inner = self.inner.lock().map_err(|_| StaleRevocation)?;
        if inner.unreadable {
            return Err(StaleRevocation);
        }
        // `Replica::check` cannot be asked this: with no selector it answers "unavailable" by
        // design, because it clears a call and not a list. The question here is only whether the
        // evidence that the list is current is young enough, and the replica answers it from the
        // heartbeat it accepted, on the local monotonic clock.
        match inner.replica.freshness(Instant::now()) {
            Freshness::Fresh | Freshness::Warning => Ok(inner.set.clone()),
            Freshness::Restricted
            | Freshness::SustainedPartition
            | Freshness::Contained
            | Freshness::Unverified => Err(StaleRevocation),
        }
    }
}

/// The selector of the Token Service's set that a verified kill stands for, or `None` when the
/// identifier cannot be read as its kind.
///
/// A session-cutoff kill (`RMP-033`) is a kill of a user whose trees began at or before a time;
/// it stands for [`RevocationSelector::SessionCutoff`] and not for a revoked user.
#[must_use]
pub fn selector_of(kill: &Kill) -> Option<RevocationSelector> {
    let Selector { kind, value, .. } = &kill.selector;
    Some(match kind {
        Kind::Tenant => RevocationSelector::TenantNamespace(Namespace::parse(value).ok()?),
        Kind::Transaction => RevocationSelector::Txn(Txn::parse(value).ok()?),
        Kind::Workload => RevocationSelector::Workload(SpiffeId::parse(value).ok()?),
        Kind::Instance => RevocationSelector::PodInstance(PodUid::parse(value).ok()?),
        Kind::User => {
            let sub = Subject::parse(value).ok()?;
            match kill.session_cutoff_unix_ms {
                None => RevocationSelector::Subject(sub),
                Some(cutoff) => RevocationSelector::SessionCutoff {
                    sub,
                    cutoff: UnixMillis(i64::try_from(cutoff).ok()?),
                },
            }
        }
        Kind::LogicalAgent => RevocationSelector::AdvisoryAgentLabel(value.clone()),
        Kind::Backend => RevocationSelector::Backend(BackendName::parse(value).ok()?),
        // A tool is named with its backend, `<backend>/<tool>`: a tool name alone is not unique.
        // The form is defined once, where the enforcement point builds the same selector.
        Kind::Tool => {
            let (backend, tool) = kill.selector.tool_parts()?;
            RevocationSelector::Tool { backend, tool }
        }
    })
}
