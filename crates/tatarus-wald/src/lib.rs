//! A Receipt WAL replica as a process.
//!
//! [`tatarus_wal`] is the replica as a library: it verifies a statement, checks that its writer
//! may write that kind, stores it and acknowledges it once it is on disk (ADR 0010). This crate
//! puts one replica on the network, over mutual TLS 1.3 with SPIFFE identities, and decides
//! where the replica's grants come from.
//!
//! They come from a signed access document. A platform administrator signs which workload may
//! write which kind of statement to the log of one deployment, and which replicas hold that
//! log ([`tatarus_wal::SignedAccess`]). The process verifies the document against the pinned
//! trust roots, checks that it names this deployment and this replica's own SPIFFE ID, and
//! refuses a version older than one it accepted. The configuration file names where the
//! document is and has no member that names a writer or a reader. It does choose the pinned
//! roots and the directory of the version state, so it is as trusted as the account that owns
//! it: see [`config`].
//!
//! [`config`] reads the process's signed and pinned inputs and starts the replica; [`log`] is
//! the logger.

pub mod config;
pub mod log;
