//! The egress enforcement point's side of a call handle: whether the call a
//! handle names is still open, and whether its tree or pod was killed
//! (`SBX-039`, `SBX-042`, `SBX-049` to `SBX-053`).
//!
//! [`crate::handle::verify`] answers what a signature can answer. Three more
//! facts decide whether a credential is added, and none of them is in the
//! handle:
//!
//! - **The call is open.** The gateway that forwarded the call reports its
//!   end with [`HandleGate::close_call`]. From then on the handle gets no
//!   credential, though its deadline has not passed (`SBX-051`).
//! - **The tree and the pod are alive.** A kill is read through
//!   [`KillView`] on every request, so a handle minted before the kill is
//!   void the moment the kill is visible here (`SBX-039`).
//! - **The handle has not been spent without bound.** Each handle carries a
//!   count of the requests made under it, capped by
//!   [`GateLimits::max_requests_per_handle`]. The operation template reads the
//!   count to hold a high-impact handle to one use (`SBX-057`).
//!
//! # Bounded memory, and what happens at the bound
//!
//! The gate remembers one entry per call until that call's handle could no
//! longer verify, then forgets it. The table has a fixed capacity. When a
//! closure has to be recorded and no room can be made, the gate does not
//! drop it: it stops honouring every handle issued up to that moment that it
//! has no entry for. Forgetting a closure would let a closed call's handle
//! work again; refusing costs availability for one handle lifetime, and that
//! is the direction this module fails in.

use std::collections::BTreeMap;

use tatarus_core::{OperationId, SpiffeId, Subject, ToolName, Txn, UnixMillis};
use tatarus_egress::PinnedOrigin;

use crate::handle::{
    HandleError, HandleKeys, MAX_HANDLE_LIFETIME, MAX_ISSUE_SKEW, Presentation, VerifiedCallHandle,
    verify,
};

/// The kill state the gate reads on every request. An implementation answers
/// from the node's signed revocation state; it must answer `true` when it
/// cannot tell, so that a gate behind a stale or unreadable list withholds.
pub trait KillView {
    /// Whether the delegation tree was killed.
    fn txn_killed(&self, txn: &Txn) -> bool;
    /// Whether the workload (the sandbox pod's identity) was killed.
    fn workload_killed(&self, workload: &SpiffeId) -> bool;
}

/// Sizes that bound the gate's memory and a handle's use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateLimits {
    /// Most calls remembered at once.
    pub max_tracked_calls: usize,
    /// Most outbound requests one handle may put a credential on.
    pub max_requests_per_handle: u32,
}

impl GateLimits {
    /// 65,536 calls and 256 requests a handle.
    pub const DEFAULT: Self = Self {
        max_tracked_calls: 65_536,
        max_requests_per_handle: 256,
    };
}

impl Default for GateLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why no credential was added to an outbound request. The request itself is
/// not refused by this module: it goes on without a credential if the egress
/// rules allow the destination at all (`SBX-053`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Withheld {
    /// The request carried no handle.
    #[error("the request carries no call handle")]
    NoHandle,
    /// The handle did not verify.
    #[error("the call handle was not accepted: {0}")]
    Invalid(#[from] HandleError),
    /// The handle's tree was killed (`SBX-039`).
    #[error("the handle's delegation tree was killed")]
    TreeKilled,
    /// The pod the handle was given to was killed.
    #[error("the handle's pod was killed")]
    PodKilled,
    /// The gateway reported the call closed (`SBX-051`).
    #[error("the handle's call has ended")]
    CallClosed,
    /// The handle has already carried as many requests as one handle may.
    #[error("the handle's request budget is spent")]
    RequestBudgetSpent,
    /// The gate could not record a closure and is refusing handles it cannot
    /// vouch for until they would have expired anyway.
    #[error("the gate is not honouring handles it has no record of")]
    Saturated,
}

/// What the egress enforcement point records for each request a credential
/// was added to (`SBX-052`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRecord {
    /// The delegation tree the request is recorded under.
    pub txn: Txn,
    /// The call.
    pub op: OperationId,
    /// The subject whose credential was added.
    pub sub: Subject,
    /// The tool that was called.
    pub tool: ToolName,
    /// The pod that made the request.
    pub pod: SpiffeId,
    /// Where the request went.
    pub origin: PinnedOrigin,
    /// Which request under this handle this is, counting from 1.
    pub sequence: u32,
    /// When the gate allowed it.
    pub at: UnixMillis,
}

/// Evidence that one outbound request may carry the credential of the
/// subject its handle names. The fields are private: only
/// [`HandleGate::credential_for`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionGrant {
    handle: VerifiedCallHandle,
    record: EgressRecord,
}

impl InjectionGrant {
    /// The verified handle the grant rests on.
    #[must_use]
    pub const fn handle(&self) -> &VerifiedCallHandle {
        &self.handle
    }

    /// Which request under the handle this is, counting from 1.
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.record.sequence
    }

    /// The record to write for this request.
    #[must_use]
    pub const fn record(&self) -> &EgressRecord {
        &self.record
    }
}

#[derive(Debug, Clone, Copy)]
struct CallEntry {
    /// After this instant no handle for the call can verify, so the entry
    /// can be forgotten.
    forget_at: UnixMillis,
    requests: u32,
    closed: bool,
}

/// The table of calls the egress enforcement point has seen or been told
/// about. See the module documentation.
#[derive(Debug)]
pub struct HandleGate {
    keys: HandleKeys,
    limits: GateLimits,
    calls: BTreeMap<OperationId, CallEntry>,
    /// Set when a closure could not be recorded: handles issued at or before
    /// this instant, for calls with no entry, are not honoured. It is never
    /// cleared and never needs to be: every handle it covers expires within
    /// one handle lifetime, and a later handle is issued after it.
    distrust_issued_through: Option<UnixMillis>,
}

impl HandleGate {
    /// A gate that accepts handles signed by `keys`.
    #[must_use]
    pub const fn new(keys: HandleKeys, limits: GateLimits) -> Self {
        Self {
            keys,
            limits,
            calls: BTreeMap::new(),
            distrust_issued_through: None,
        }
    }

    /// The pinned keys, to rotate or revoke one.
    pub const fn keys_mut(&mut self) -> &mut HandleKeys {
        &mut self.keys
    }

    /// How many calls the gate is remembering.
    #[must_use]
    pub fn tracked_calls(&self) -> usize {
        self.calls.len()
    }

    /// Decides whether an outbound request gets a credential.
    ///
    /// `token` is the handle the request carried, if any. `presentation`
    /// holds what the egress point itself knows about the request.
    ///
    /// # Errors
    /// [`Withheld`], naming the first check that failed. The checks run in
    /// this order: a handle is present; it verifies; neither its tree nor its
    /// pod is killed; the call is not closed; the gate can vouch for the
    /// handle; the handle's request budget is not spent.
    pub fn credential_for(
        &mut self,
        token: Option<&str>,
        presentation: &Presentation<'_>,
        kills: &dyn KillView,
    ) -> Result<InjectionGrant, Withheld> {
        let token = token.ok_or(Withheld::NoHandle)?;
        let handle = verify(token, &self.keys, presentation)?;
        let claims = handle.claims();
        if kills.txn_killed(&claims.txn) {
            return Err(Withheld::TreeKilled);
        }
        if kills.workload_killed(&claims.pod) {
            return Err(Withheld::PodKilled);
        }
        let now = presentation.now;
        let known = self.calls.get(&claims.op).copied();
        if known.is_some_and(|entry| entry.closed) {
            return Err(Withheld::CallClosed);
        }
        if known.is_none() {
            if self
                .distrust_issued_through
                .is_some_and(|through| claims.issued_at <= through)
            {
                return Err(Withheld::Saturated);
            }
            if !self.make_room(now) {
                return Err(Withheld::Saturated);
            }
        }
        let requests = known.map_or(0, |entry| entry.requests);
        if requests >= self.limits.max_requests_per_handle {
            return Err(Withheld::RequestBudgetSpent);
        }
        let sequence = requests.saturating_add(1);
        self.calls.insert(
            claims.op.clone(),
            CallEntry {
                forget_at: known.map_or(claims.expires_at, |entry| {
                    entry.forget_at.max(claims.expires_at)
                }),
                requests: sequence,
                closed: false,
            },
        );
        let record = EgressRecord {
            txn: claims.txn.clone(),
            op: claims.op.clone(),
            sub: claims.sub.clone(),
            tool: claims.tool.clone(),
            pod: claims.pod.clone(),
            origin: claims.origin.clone(),
            sequence,
            at: now,
        };
        Ok(InjectionGrant { handle, record })
    }

    /// Records that the call `op` has ended. The gateway that forwarded the
    /// call reports this when the response has been returned, the caller went
    /// away or the deadline passed. From here on no handle for `op` gets a
    /// credential.
    ///
    /// The call may be one the gate has never seen: a server that made no
    /// outbound request while the call ran must not be able to make one
    /// afterwards.
    pub fn close_call(&mut self, op: &OperationId, now: UnixMillis) {
        // A handle the pod already holds was issued before the call closed.
        // The Token Service's clock may be ahead of this one by at most
        // `MAX_ISSUE_SKEW`, or the handle would not verify here, so every
        // such handle has expired by this instant.
        let forget_at = now.plus(MAX_ISSUE_SKEW).plus(MAX_HANDLE_LIFETIME);
        if let Some(entry) = self.calls.get_mut(op) {
            entry.closed = true;
            entry.forget_at = entry.forget_at.max(forget_at);
            return;
        }
        if self.make_room(now) {
            self.calls.insert(
                op.clone(),
                CallEntry {
                    forget_at,
                    requests: 0,
                    closed: true,
                },
            );
        } else {
            // No room to remember this closure. Stop honouring every handle
            // the gate has no entry for and that could belong to it.
            let through = now.plus(MAX_ISSUE_SKEW);
            self.distrust_issued_through = Some(
                self.distrust_issued_through
                    .map_or(through, |t| t.max(through)),
            );
        }
    }

    /// Forgets calls whose handles can no longer verify. Called by
    /// [`Self::credential_for`] and [`Self::close_call`] when the table is
    /// full; a caller may also run it on a timer.
    pub fn prune(&mut self, now: UnixMillis) {
        self.calls.retain(|_, entry| now < entry.forget_at);
    }

    /// Whether there is room for one more entry, after pruning if needed.
    fn make_room(&mut self, now: UnixMillis) -> bool {
        if self.calls.len() < self.limits.max_tracked_calls {
            return true;
        }
        self.prune(now);
        self.calls.len() < self.limits.max_tracked_calls
    }
}
