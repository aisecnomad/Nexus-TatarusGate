//! Restore verification for Nexus TatarusGate: what a cluster must show before
//! it serves a high-impact call from a store restored from a backup.
//!
//! A backup is old. Between the backup and the restore the cluster minted
//! tokens that reserved spend under cumulative limits, used approval tickets,
//! and accepted revocations. A store that comes back without them admits a
//! call a correct total would refuse, accepts a ticket that was used, and
//! serves a workload that was killed. The specification closes the cluster to
//! high-impact calls and new delegations until the totals are rebuilt from the
//! receipts and every revocation recorded after the backup is applied
//! (`DEP-081`, `REV-147`, `REV-148`; the restore delivery of phase 3a,
//! `RMP-074`).
//!
//! This crate is the check, as a library. It is not the restore, and it
//! changes no store.
//!
//! ```text
//!  verified WAL records ──► Evidence ──┐
//!  Registry (re-applied) ─► rebuild ◄──┤  RequestArchive
//!                              │       │
//!  restored store ────────► Plan ◄─────┘
//!                              │   operator tooling applies the plan
//!                              ▼
//!  restored store (again) ► RestoreGate::open ──► admit(call)
//! ```
//!
//! 1. [`Evidence::from_verified`] indexes records the Receipt WAL's reader
//!    already verified: signed under a certified node key, by a workload
//!    granted to write that kind of statement. A record that did not verify
//!    is not in the input, so a forged intent cannot add spend to a total and
//!    a forged outcome cannot release one.
//! 2. [`rebuild`] reads each reservation back from the records and says which
//!    limits it could rebuild whole and which it holds, with why.
//! 3. [`Plan::new`] compares the result with a reading of the restored store
//!    ([`RestoredStore`]) and lists what to add and what stops the restore.
//! 4. [`RestoreGate`] opens only when a second reading of the store holds
//!    everything the plan requires.
//!
//! # Decisions the specification leaves open
//!
//! - **A reservation that cannot be rebuilt holds its limit** (`DEP-Q14`). It
//!   does not charge a worst case. A total that may be too low fails open, so
//!   no high-impact call under the limit is served until a later run, with
//!   more records, has no hold. A record that cannot be attributed to any
//!   limit holds every limit.
//! - **The amount has to be read again.** No record carries it. The mint log
//!   is documented to hold "the operation, the amount and the request
//!   digest", and the WAL's mint record has no member for the amount. The
//!   amount is read from the canonical request bytes, the way the Token
//!   Service read it, so the rebuild needs them: a [`RequestArchive`] that
//!   keeps the bytes of a high-impact request for as long as the longest
//!   window of a limit. Where the bytes are gone the limit is held. Either
//!   an optional amount on the mint record, or keeping the bytes, makes the
//!   rebuild complete. Neither is decided.
//! - **Revocation sequence numbers are dense and start at 1**, as the
//!   revocation journal enforces (`REV-Q16`). A number neither the store nor
//!   the records hold stops the restore. Revocations are applied, and a lift
//!   is not modelled.
//! - **Trees and tickets from before the restore end.** The store's record of
//!   them is as old as the backup. [`RestoreGate::may_continue_tree`] and
//!   [`RestoreGate::may_redeem_ticket`] hold the rule the specification gives
//!   for a lost cluster.
//! - **Only limits the Registry names are served.** A limit a policy rule sets
//!   has no amount source here and stays closed after a restore.
//!
//! # What the crate takes on trust
//!
//! - **The records are complete for the span asserted** ([`Coverage`]). The
//!   crate cannot check it. A reader that asked a quorum of replicas, and that
//!   knows of no gap in the span, may assert it.
//! - **The Registry snapshot is current, and says when the limits last
//!   changed.** The Registry is re-applied from signed artifacts, so the
//!   snapshot comes from there and not from the restored database. Each
//!   entry's version is checked against the version each intent was decided
//!   under, and a call decided before the entry's limits last changed
//!   ([`EntryLimits::limits_unchanged_since`]) holds them, because its amount
//!   cannot be read under the new argument.
//! - **The restored store is the only writer of the tenant's totals**, and
//!   nothing minted against the old store after the restore began.
//! - **Which entry is which workload.** The holder of an agent total is the
//!   Registry entry of the caller, which the snapshot maps from the workload
//!   as it stands. A workload that was mapped to another entry inside a
//!   window is charged to the new one; the snapshot has no history of the
//!   mapping.
//! - **One writer for each record, and one mint for each operation.** The
//!   reader that builds [`VerifiedRecords`](tatarus_wal::reconcile::VerifiedRecords)
//!   gives each record the writer its signing key is certified for. An
//!   outcome signed by another instance than the one that signed the intent
//!   is not applied, the way the WAL's own reconciliation does not apply it.
//!   Two mints for one operation hold every limit.
//! - **The readings are the caller's.** [`Coverage`], the time the store was
//!   brought up, and the second reading of the store are values the caller
//!   supplies. The crate checks them against each other and against the
//!   plan, and cannot check that they are true: an unrelated or invented one
//!   lets a plan or a gate open that the facts would not.
//! - **Each [`Rebuilt`] is made from the [`Evidence`] it is given to
//!   [`Plan::new`] with.** The two are not bound to each other by a value.
//!
//! # What it does not do
//!
//! - It does not restore anything, read a store, or call a service.
//! - It does not re-apply an erasure. A restore must never bring a destroyed
//!   key back, and this crate does not check that.
//! - It does not cover a store that is not the tenant's home for its totals.
//! - Nothing in the workspace calls it. A restore has not been run.
//!
//! # Time
//!
//! The windows are read at the earlier of the time given to [`rebuild`] and
//! the end of the records' coverage, and a plan is as old as that. A gate
//! opens on a plan no older than [`MAX_PLAN_AGE`] at the time it is asked, so
//! the bound runs from when the records were read and not from when the
//! function was called.
//!
//! # Known limits, open
//!
//! - **A record that cannot be attributed holds every limit of every
//!   tenant**, for the time of the record plus the longest window, and the
//!   crate has no input for an operator's acknowledgement of one. An orphan
//!   outcome, a second intent, a mint with no intent, and an intent for a
//!   Registry entry the snapshot lacks each do this. It fails closed and is an
//!   availability cost that one enrolled writer can impose after a restore.
//! - **A snapshot holds one entry for each backend name.** Two tenants that
//!   use one backend name cannot be given one snapshot, and a snapshot made
//!   for one tenant treats another tenant's calls to a backend of that name as
//!   its own, which holds its limits. The tenant of a call is not read from
//!   the intent's actor.
//! - **A newer plan replaces the limits served** without comparing its
//!   records with the older plan's.
//! - **Informational findings share one cap**, so a flood of one kind can push
//!   out another.
//!
//! Over-counting is the failure the design accepts: where a backup and the
//! records differ, the plan takes the larger amount and the later time, and a
//! standing that counts, and a reservation only the backup held is kept and
//! required again. A restore can refuse a call a correct total would admit.
//! Against the assumptions above and the limits listed, it does not admit one
//! a correct total would refuse. Where an assumption fails, that is not
//! claimed.

mod evidence;
mod gate;
mod plan;
mod rebuild;

pub use evidence::{Conflict, Coverage, CoverageError, Evidence};
pub use gate::{CallClass, MAX_PLAN_AGE, OpenRefusal, Refusal, RestoreGate};
pub use plan::{
    Finding, MAX_INFORMATIONAL_FINDINGS, MAX_REPORTED, Plan, PlanError, RestoredStore,
    RevocationStep, StoreError, Unapplied,
};
pub use rebuild::{
    AmountFault, EntryLimits, HoldReason, Rebuilt, RegistrySnapshot, RequestArchive, SnapshotError,
    ToolLimitSpec, Unavailable, rebuild,
};
