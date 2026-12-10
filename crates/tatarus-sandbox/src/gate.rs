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
//! # One handle for one call
//!
//! The first handle the gate honours for a call is the call's handle. A
//! later handle for the same call is honoured only if every claim is the
//! same; one that names another tree, pod, origin, subject or deadline is
//! refused. So the request count, the closure and the kill checks are about
//! one set of claims, and a second handle cannot bring a fresh budget or a
//! tree that was not killed.
//!
//! This holds for as long as the gate remembers the call, which is until
//! the first handle's deadline. That the Token Service issues one handle
//! for one call at all is the Token Service's rule: a second handle with a
//! later deadline, presented after the first has expired and been forgotten,
//! is a call the gate has not seen.
//!
//! # What the gate remembers, and for how long
//!
//! An entry lives until its handle's deadline. After that the handle no
//! longer verifies, so nothing is lost by forgetting it. A closure reported
//! for a call the gate never saw is kept until the deadline the gateway
//! reports with it.
//!
//! # When the gate cannot know
//!
//! Two cases leave the gate unable to say whether a call was closed, and in
//! both it refuses:
//!
//! - **A gate that has just started** knows of no closure made before it
//!   started. It refuses every handle issued up to its start, plus the clock
//!   skew a verifier allows. A restart therefore costs the calls in flight
//!   their credential, and calls that begin in the first seconds after it
//!   (the width of that skew) theirs.
//! - **A full table** cannot record a closure. The gate then refuses every
//!   handle it has no entry for whose deadline is at or before the lost
//!   closure's: any of them could be the closed call's.
//!
//! # What this does not cover
//!
//! One gate is one table. Several replicas of an egress point each count a
//! handle's requests separately, and a closure must reach every one of them.
//! Nothing here shares state between replicas (`SBX-Q10`). The start rule
//! rests on the Token Service's clock being no more than
//! [`MAX_ISSUE_SKEW`] ahead of the gate's; a handle from a clock further
//! ahead is refused as not yet valid when first presented, which makes that
//! state visible, and it could pass the start rule once the gate's clock
//! catches up.

use std::collections::BTreeMap;

use tatarus_core::{OperationId, Sha256Digest, SpiffeId, Subject, ToolName, Txn, UnixMillis};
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
    /// The call already has a handle, and this one says something else.
    #[error("the call already has another handle")]
    AnotherHandle,
    /// The handle was issued before this gate started, so the gate cannot
    /// know whether its call was closed.
    #[error("the handle was issued before this gate started")]
    PredatesGate,
    /// The table is full, or was full when a closure had to be recorded, and
    /// the gate is refusing handles it cannot vouch for.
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
#[derive(Debug, PartialEq, Eq)]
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
    /// The fingerprint of the one handle honoured for this call. `None` for
    /// a call that was closed before the gate saw a handle for it.
    handle: Option<Sha256Digest>,
    /// The handle's deadline. From this instant no handle for the call
    /// verifies, so the entry can be forgotten.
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
    /// Handles issued at or before this instant, for calls with no entry,
    /// are not honoured: the gate was not running when they were issued and
    /// cannot know whether their calls were closed.
    distrust_issued_through: UnixMillis,
    /// Set when a closure could not be recorded: handles whose deadline is
    /// at or before this instant, for calls with no entry, are not honoured.
    /// It is never cleared and never needs to be: every handle it covers has
    /// expired once the clock passes it.
    distrust_expiring_through: Option<UnixMillis>,
}

impl HandleGate {
    /// A gate that accepts handles signed by `keys`, starting at
    /// `started_at`. It has no record of anything before then, so it does
    /// not honour a handle issued before then.
    #[must_use]
    pub fn new(keys: HandleKeys, limits: GateLimits, started_at: UnixMillis) -> Self {
        Self {
            keys,
            limits,
            calls: BTreeMap::new(),
            distrust_issued_through: started_at.plus(MAX_ISSUE_SKEW),
            distrust_expiring_through: None,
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
    /// pod is killed; the call is not closed; the handle is the call's one
    /// handle; the gate can vouch for it; its request budget is not spent.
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
        let fingerprint = claims.fingerprint();
        let requests = match self.calls.get(&claims.op) {
            Some(entry) if entry.closed => return Err(Withheld::CallClosed),
            Some(entry) if entry.handle != Some(fingerprint) => {
                return Err(Withheld::AnotherHandle);
            }
            Some(entry) => entry.requests,
            None => {
                if claims.issued_at <= self.distrust_issued_through {
                    return Err(Withheld::PredatesGate);
                }
                if self
                    .distrust_expiring_through
                    .is_some_and(|through| claims.expires_at <= through)
                    || !self.make_room(now)
                {
                    return Err(Withheld::Saturated);
                }
                0
            }
        };
        if requests >= self.limits.max_requests_per_handle {
            return Err(Withheld::RequestBudgetSpent);
        }
        let sequence = requests.saturating_add(1);
        self.calls.insert(
            claims.op.clone(),
            CallEntry {
                handle: Some(fingerprint),
                forget_at: claims.expires_at,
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
    /// away or the deadline passed, together with `expires_at`, the deadline
    /// of the handle it forwarded. From here on no handle for `op` gets a
    /// credential.
    ///
    /// The call may be one the gate has never seen: a server that made no
    /// outbound request while the call ran must not be able to make one
    /// afterwards. The gate then keeps the closure until `expires_at`, and
    /// never longer than the longest life a handle issued by now could have.
    /// A deadline that has already passed needs no record: the handle no
    /// longer verifies.
    pub fn close_call(&mut self, op: &OperationId, expires_at: UnixMillis, now: UnixMillis) {
        let longest = now.plus(MAX_ISSUE_SKEW).plus(MAX_HANDLE_LIFETIME);
        let forget_at = expires_at.min(longest);
        if let Some(entry) = self.calls.get_mut(op) {
            entry.closed = true;
            entry.forget_at = entry.forget_at.max(forget_at);
            return;
        }
        if forget_at <= now {
            return;
        }
        if self.make_room(now) {
            self.calls.insert(
                op.clone(),
                CallEntry {
                    handle: None,
                    forget_at,
                    requests: 0,
                    closed: true,
                },
            );
        } else {
            // No room to remember this closure. Stop honouring every handle
            // the gate has no entry for that could be this call's: those
            // whose deadline is no later than the one reported.
            self.distrust_expiring_through = Some(
                self.distrust_expiring_through
                    .map_or(forget_at, |through| through.max(forget_at)),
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
