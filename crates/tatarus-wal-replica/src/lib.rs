//! A Receipt WAL replica as a service.
//!
//! [`tatarus_wal::serve`] is the replica: it stores a signed statement only
//! when the caller proved, on mutual TLS, a SPIFFE ID that may write that kind
//! of statement, and the statement is signed by a node audit key certified
//! for that caller. Who may write, record a person's decision, and read is a
//! [`tatarus_wal::WalAccess`]. This crate is what runs the replica as a
//! process: it reads that grant from a document a platform administrator
//! signed for one cluster ([`policy`]), the files it starts from
//! ([`files`]), and writes what the replica reports to stderr ([`log`]).
//!
//! The binary is `tatarus-wal-replica serve`; its module documentation lists
//! what it refuses to start on.

pub mod files;
pub mod log;
pub mod policy;
