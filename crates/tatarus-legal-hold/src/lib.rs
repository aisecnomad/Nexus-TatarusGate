//! Legal holds for Nexus TatarusGate.
//!
//! Retention deletes receipts, approvals and approval assertions after 400
//! days and request logs after 30. A legal hold suspends that deletion for the
//! subjects or the delegation trees it names, and a hold that names a subject
//! also suspends that subject's erasure, until the hold is lifted. Placing a
//! hold leaves a receipt, and so does lifting one. This crate is the register
//! of holds, the receipts, and the retention sweep that consults the register
//! (requirements OBS-110, OBS-111; OBS-112 and MEM-094 for context).
//!
//! # Shape
//!
//! - [`LegalHoldRegister`] keeps every [`Hold`] ever placed and indexes the
//!   active ones by [`Subject`](tatarus_core::Subject) and by
//!   [`Txn`](tatarus_core::Txn). [`LegalHoldRegister::place`] and
//!   [`LegalHoldRegister::lift`] each return a [`HoldReceipt`]; a hold is
//!   active from placement to lifting and never expires by time.
//! - [`RetentionSweep`] (or [`retention_filter`]) takes a slice of
//!   [`RetainedRecord`]s and a [`RetentionPolicy`] and returns a
//!   [`Disposition`] for each: [`Disposition::Delete`], or
//!   [`Disposition::Keep`] because the record is within its period or because
//!   an active hold names its subject or tree. Lifting a hold deletes nothing;
//!   the next sweep deletes what the hold had protected.
//! - [`LegalHoldRegister::is_held`] and [`LegalHoldRegister::is_tree_held`]
//!   answer the memory guard's erasure path and any other code that must
//!   stop before destroying a held subject's records.
//! - [`HoldAuthority`] is the port through which the embedding service
//!   decides who may place or lift a hold.
//!
//! The crate is a pure library: no I/O, no network, no clock of its own. Every
//! operation is given `now`, every receipt is a deterministic function of its
//! inputs, and nothing here allocates beyond the register's bounds
//! ([`DEFAULT_CAPACITY`] holds, [`MAX_TARGETS_PER_HOLD`] targets each,
//! [`MAX_REASON_BYTES`] of reason).
//!
//! # Receipts and the ledger
//!
//! A [`HoldReceipt`] carries its RFC 8785 canonical bytes
//! ([`HoldReceipt::canonical_bytes`]) and their SHA-256
//! ([`HoldReceipt::digest`]). The body names the schema
//! [`HOLD_RECEIPT_SCHEMA`], the kind (`placed` or `lifted`), the hold id, the
//! sorted targets, the actor, the time as RFC 3339 text and the reason. Two
//! registers given the same placements produce byte-identical receipts.
//!
//! The audit ledger's chained receipt body (`tatarus_audit_ledger::ReceiptBody`)
//! describes a decision about a request, with a trace id, an enforcement mode
//! and a keyed hash of call arguments that a hold has no counterpart for, so
//! this crate does not convert into it. The embedding service appends a hold
//! receipt the way it appends any administrative action: as an
//! `AdminAction` receipt whose payload digest is [`HoldReceipt::digest`],
//! with the canonical bytes kept beside it, or as a leaf of its own in the
//! same chain. What matters for OBS-111 is that both bytes and digest are
//! fixed before the register changes, so a hold without a durable receipt
//! can be rolled back and never silently exists.
//!
//! # The memory guard
//!
//! The memory guard's tombstone already has a held state
//! (`Tombstone::hold` and `Tombstone::release_hold` in
//! `tatarus-memory-guard`). The erasure orchestrator consults
//! [`LegalHoldRegister::is_held`] with the subject before it sends any
//! provider delete: `true` means the tombstone is put in the held state and no
//! delete is sent; when a later check answers `false`, the hold is released
//! and the erasure runs. This crate does not depend on the memory guard and
//! the memory guard does not depend on this crate; the orchestrator joins the
//! two.
//!
//! # Backups (OBS-112)
//!
//! A backup is never a way around retention. This crate cannot see a backup,
//! but the rule it supports is simple: the records inside a backup are
//! [`RetainedRecord`]s like any other, and the same sweep, against the same
//! register, decides them. A backup that contains a record the sweep would
//! delete has expired with that record; a backup that contains a held
//! record is kept, held, until the hold is lifted and the next sweep runs.
//!
//! # Open question OBS-Q16: who may place or lift a hold
//!
//! The specification gives retention periods and says a hold is receipted,
//! but does not say which role may place or lift one; the console's role
//! list has no legal or compliance role. This crate therefore does not fix
//! the role. It records whoever acted as an [`Actor`], a person by opaque
//! [`PersonId`](tatarus_core::PersonId) or a workload by
//! [`SpiffeId`](tatarus_core::SpiffeId), in both the hold and the receipt,
//! and asks the [`HoldAuthority`] port before acting. The port is the
//! embedding service's: [`DenyAll`] is the fail-closed default until a
//! deployment answers the question, [`ActorAllowList`] serves a deployment
//! that names its hold officers in configuration, and a two-person rule or a
//! role lookup is a few lines against the trait. When the specification
//! settles the role, the port is where it lands; the receipts written in the
//! meantime already say who did what.
//!
//! OBS-Q16 also leaves open what "request logs" covers and whether the 400
//! day default may be set below a six-month floor. [`RetentionPolicy`] takes
//! the four periods as values and applies no floor; the deployment's
//! configuration validation is where a floor belongs once it is decided.

mod authority;
mod error;
mod hold;
mod receipt;
mod register;
mod retention;

pub use authority::{ActorAllowList, DenyAll, HoldAuthority};
pub use error::{HoldAction, LegalHoldError};
pub use hold::{
    Actor, Hold, HoldId, HoldReason, HoldSpec, HoldTarget, Lift, MAX_REASON_BYTES,
    MAX_TARGETS_PER_HOLD,
};
pub use receipt::{HOLD_RECEIPT_SCHEMA, HoldReceipt, HoldReceiptKind};
pub use register::{DEFAULT_CAPACITY, LegalHoldRegister};
pub use retention::{
    DAY, Disposition, KeepReason, RecordClass, RetainedRecord, RetentionPolicy, RetentionSweep,
    retention_filter,
};
